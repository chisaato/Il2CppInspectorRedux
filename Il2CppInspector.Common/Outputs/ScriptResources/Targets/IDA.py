# IDA-specific implementation
import os
import re
import time
import struct
import shutil
import itertools
import ida_kernwin
import ida_name
import ida_idaapi
import ida_typeinf
import ida_bytes
import ida_nalt
import ida_ida
import ida_ua
import ida_segment
import ida_funcs
import ida_xref
import ida_loader
import ida_strlist
import ida_pro

IDACLANG_AVAILABLE = False
FOLDERS_AVAILABLE = False

if ida_pro.IDA_SDK_VERSION > 770:
    import ida_srclang
    import ida_dirtree

    IDACLANG_AVAILABLE = True
    FOLDERS_AVAILABLE = True
    print("IDACLANG available")

try:
    from typing import TYPE_CHECKING, Union

    if TYPE_CHECKING:
        from ..shared_base import (
            BaseStatusHandler,
            BaseDisassemblerInterface,
            ScriptContext,
        )
        from datetime import datetime
except ImportError:
    pass

TINFO_DEFINITE = (
    0x0001  # These only exist in idc for some reason, so we redefine it here
)
DEFAULT_TIL: "ida_typeinf.til_t" = None  # type: ignore

# Strip trailing function identifier before '(' while avoiding '_' which may be a macro in SDK headers
_TRAILING_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\s*$")


def _normalize_function_signature(sig: str) -> str:
    paren_idx = sig.find("(")
    if paren_idx == -1:
        return sig
    prefix = sig[:paren_idx]
    if "(" in prefix:
        return sig
    normalized_prefix = _TRAILING_IDENT_RE.sub("__il2cpp_fn", prefix, count=1)
    if normalized_prefix == prefix:
        return sig
    return normalized_prefix + sig[paren_idx:]


class IDADisassemblerInterface(BaseDisassemblerInterface):
    supports_fake_string_segment = True

    _status: BaseStatusHandler

    _type_cache: dict
    _folders: set[str]

    _function_dirtree: "ida_dirtree.dirtree_t"
    _cached_genflags: int
    _autoanalysis_disabled: bool
    _fast_func_bounds: bool
    _skip_function_creation: bool
    _skip_func_types: bool
    _skip_dirtree: bool
    _skip_strlist: bool
    _skip_xrefs: bool
    _is_32_bit: bool
    _fake_segments_base: int
    _use_fast_func_start: bool
    _fallback_insn_step: int
    _deferred_decode_ranges: list[tuple[int, int]]

    _original_selected_parser: str | None

    def __init__(self, status: BaseStatusHandler):
        self._status = status

        self._type_cache = {}
        self._folders = set()

        self._cached_genflags = 0
        self._autoanalysis_disabled = False
        self._fast_func_bounds = os.environ.get("IL2CPP_FAST_FUNC_BOUNDS", "") == "1"
        self._skip_function_creation = os.environ.get("IL2CPP_SKIP_FUNC_CREATION", "") == "1"
        self._skip_func_types = os.environ.get("IL2CPP_SKIP_FUNC_TYPES", "") == "1"
        self._skip_dirtree = os.environ.get("IL2CPP_SKIP_DIRTREE", "") == "1"
        self._skip_strlist = os.environ.get("IL2CPP_SKIP_STRLIST", "") == "1"
        self._skip_xrefs = os.environ.get("IL2CPP_SKIP_XREFS", "") == "1"
        self._is_32_bit = False
        self._fake_segments_base = 0
        self._use_fast_func_start = ida_pro.IDA_SDK_VERSION >= 940
        self._fallback_insn_step = 4
        self._deferred_decode_ranges = []

        self._original_selected_parser = None

    def _get_type(self, type: str):
        cached = self._type_cache.get(type)
        if cached is not None or type in self._type_cache:
            return cached

        info = ida_typeinf.idc_parse_decl(DEFAULT_TIL, type, ida_typeinf.PT_RAWARGS)
        if info is None:
            print(f"Failed to create type {type}.")
            self._type_cache[type] = None
            return None

        parsed = info[1:]
        self._type_cache[type] = parsed
        return parsed

    def get_script_directory(self) -> str:
        return os.path.dirname(os.path.realpath(__file__))

    def _find_precompiled_tils(self) -> list[str]:
        script_dir = self.get_script_directory()
        til_files: list[str] = []

        til_dir = os.path.join(script_dir, "til")
        if os.path.isdir(til_dir):
            entries = [
                os.path.join(til_dir, name)
                for name in os.listdir(til_dir)
                if name.lower().endswith(".til") and os.path.isfile(os.path.join(til_dir, name))
            ]
            entries.sort(key=lambda p: (0 if "base" in os.path.basename(p).lower() else 1, os.path.basename(p).lower()))
            til_files.extend(entries)

        if not til_files:
            header_rel = "%TYPE_HEADER_RELATIVE_PATH%"
            header_stem = os.path.splitext(os.path.basename(header_rel))[0]
            for candidate in (
                os.path.join(script_dir, f"{header_stem}.til"),
                os.path.join(script_dir, "il2cpp.til"),
            ):
                if os.path.isfile(candidate):
                    til_files.append(candidate)
                    break

        return til_files

    def _get_idb_directory(self) -> str:
        idb_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        if idb_path:
            return os.path.dirname(os.path.abspath(idb_path))
        input_path = ida_nalt.get_input_file_path()
        if input_path:
            return os.path.dirname(os.path.abspath(input_path))
        return ""

    def _load_precompiled_tils(self) -> int:
        til_files = self._find_precompiled_tils()
        if not til_files:
            return 0

        idb_dir = self._get_idb_directory()
        loaded = 0
        t0 = time.monotonic()
        addtil_failed = getattr(ida_typeinf, "ADDTIL_FAILED", 0)
        for til_path in til_files:
            target_til = til_path
            if idb_dir and os.path.realpath(os.path.dirname(til_path)) != os.path.realpath(idb_dir):
                dst_til = os.path.join(idb_dir, os.path.basename(til_path))
                try:
                    if not os.path.isfile(dst_til) or os.path.getsize(dst_til) != os.path.getsize(til_path) or os.path.getmtime(dst_til) < os.path.getmtime(til_path):
                        shutil.copy2(til_path, dst_til)
                    target_til = dst_til
                    print(f"Synced precompiled TIL alongside IDB: {dst_til}")
                except OSError as e:
                    print(f"Warning: could not copy TIL to IDB dir ({e}), loading from {til_path}")

            res = ida_typeinf.add_til(target_til, ida_typeinf.ADDTIL_DEFAULT)
            if res != addtil_failed:
                loaded += 1
                print(f"Loaded precompiled TIL: {target_til} (status={res})")
            else:
                print(f"Warning: failed to load precompiled TIL: {target_til}")

        print(f"Loaded {loaded}/{len(til_files)} precompiled TIL(s) in {time.monotonic() - t0:.2f}s")
        return loaded

    def on_start(self):
        # Disable autoanalysis
        self._cached_genflags = ida_ida.inf_get_genflags()
        self._autoanalysis_disabled = (self._cached_genflags & ida_ida.INFFL_AUTO) == 0
        ida_ida.inf_set_genflags(self._cached_genflags & ~ida_ida.INFFL_AUTO)

        # Unload type libraries we know to cause issues - like the c++ linux one
        PROBLEMATIC_LINUX_TYPELIBS = [
            f"gnulnx_{x}" for x in ["x86", "x64", "arm", "arm64"]
        ]
        PROBLEMATIC_WINDOWS_TYPELIBS = [
            "_".join(x)
            for x in itertools.product(
                ["mssdk64", "mssdk"],
                ["2000", "nt", "vista", "win10", "win7", "win8", "win81", "ws03", "xp"],
            )
        ]
        PROBLEMATIC_TYPELIBS = PROBLEMATIC_LINUX_TYPELIBS + PROBLEMATIC_WINDOWS_TYPELIBS

        for lib in PROBLEMATIC_TYPELIBS:
            ida_typeinf.del_til(lib)

        # Set name mangling to GCC 3.x and display demangled as default
        ida_ida.inf_set_demnames(ida_ida.DEMNAM_GCC3 | ida_ida.DEMNAM_NAME)

        self._status.update_step("Processing Types")

        if self._load_precompiled_tils() == 0:
            if IDACLANG_AVAILABLE:
                header_path = os.path.join(
                    self.get_script_directory(), "%TYPE_HEADER_RELATIVE_PATH%"
                )
                ida_srclang.set_parser_argv(
                    "clang", "-target %CLANG_TARGET% -x c++ -D_IDACLANG_=1"
                )  # -target required for 8.3+
                ida_srclang.parse_decls_with_parser("clang", None, header_path, True)
            else:
                original_macros = ida_typeinf.get_c_macros()
                if original_macros is None:
                    original_macros = ""

                ida_typeinf.set_c_macros(original_macros + ";_IDA_=1")
                ida_typeinf.idc_parse_types(
                    os.path.join(
                        self.get_script_directory(), "%TYPE_HEADER_RELATIVE_PATH%"
                    ),
                    ida_typeinf.PT_FILE,
                )
                ida_typeinf.set_c_macros(original_macros)

        if self._skip_function_creation:
            print("IL2CPP_SKIP_FUNC_CREATION=1, skipping function boundaries")

        if FOLDERS_AVAILABLE and not self._skip_dirtree:
            self._function_dirtree = ida_dirtree.get_std_dirtree(
                ida_dirtree.DIRTREE_FUNCS
            )

        self._is_32_bit = ida_ida.inf_is_32bit_exactly()
        proc_name = (ida_ida.inf_get_procname() or "").lower()
        self._fallback_insn_step = 4 if proc_name.startswith("arm") else 1

        # Switch to legacy parser for fast per-function declaration parsing (>= 940 covers IDA 9.4/9.5+)
        if IDACLANG_AVAILABLE and ida_pro.IDA_SDK_VERSION >= 940:
            try:
                self._original_selected_parser = ida_srclang.get_selected_parser_name()
                if self._original_selected_parser != "legacy":
                    ida_srclang.select_parser_by_name("legacy")
            except Exception as e:
                print(f"Note: could not switch parser to legacy: {e}")
                self._original_selected_parser = None

    def on_finish(self):
        ida_ida.inf_set_genflags(self._cached_genflags)

        if (
            IDACLANG_AVAILABLE
            and ida_pro.IDA_SDK_VERSION >= 940
            and self._original_selected_parser
        ):
            try:
                ida_srclang.select_parser_by_name(self._original_selected_parser)
            except Exception:
                pass

        if self._deferred_decode_ranges:
            self._status.update_step("Decoding loader function bodies", len(self._deferred_decode_ranges))
            t0 = time.monotonic()
            decode_range = self._decode_range
            update_progress = self._status.update_progress
            for start_ea, limit_ea in self._deferred_decode_ranges:
                decode_range(start_ea, limit_ea)
                update_progress()
            print(f"[IL2CPP] Decoded {len(self._deferred_decode_ranges)} loader function bodies in {time.monotonic() - t0:.2f}s")
            self._deferred_decode_ranges.clear()

        if not self._skip_xrefs:
            self._load_precomputed_xrefs()

        if not self._skip_strlist:
            self._status.update_step("Building string list")
            t0 = time.monotonic()
            ida_strlist.build_strlist()
            qty = ida_strlist.get_strlist_qty()
            print(f"[IL2CPP] Built string list: {qty} strings in {time.monotonic() - t0:.2f}s")

    def _load_precomputed_xrefs(self):
        xrefs_rel = "%XREFS_RELATIVE_PATH%"
        if not xrefs_rel:
            return

        xrefs_path = os.path.join(self.get_script_directory(), xrefs_rel)
        if not os.path.isfile(xrefs_path):
            return

        with open(xrefs_path, "rb") as f:
            buf = f.read()

        if len(buf) < 16:
            return

        magic, version, count, _ = struct.unpack_from("<4sIII", buf, 0)
        if magic != b"I2XR" or version != 1 or count == 0:
            return

        payload_end = 16 + count * 17
        if len(buf) < payload_end:
            print(f"[IL2CPP] Warning: truncated xref file {xrefs_path}")
            return

        self._status.update_step("Applying precomputed data xrefs", count)
        t0 = time.monotonic()
        kind_map = (ida_xref.dr_O, ida_xref.dr_O, ida_xref.dr_W, ida_xref.dr_R)
        add_dref = ida_xref.add_dref
        create_insn = ida_ua.create_insn
        dr_o = ida_xref.dr_O
        update_progress = self._status.update_progress
        view = memoryview(buf)[16:payload_end]

        for from_ea, to_ea, kind in struct.iter_unpack("<QQB", view):
            dref_kind = kind_map[kind] if kind < 4 else dr_o
            if not add_dref(from_ea, to_ea, dref_kind):
                if create_insn(from_ea) > 0:
                    add_dref(from_ea, to_ea, dref_kind)
            update_progress()

        print(f"[IL2CPP] Applied {count} precomputed data xrefs in {time.monotonic() - t0:.2f}s")

    def _decode_range(self, start: int, limit: int):
        cur = start
        create_insn = ida_ua.create_insn
        get_flags = ida_bytes.get_flags
        is_code = ida_bytes.is_code
        get_item_size = ida_bytes.get_item_size
        step = self._fallback_insn_step
        while cur < limit:
            if is_code(get_flags(cur)):
                sz = get_item_size(cur)
            else:
                sz = create_insn(cur)
            cur += sz if sz > 0 else step

    def define_function(self, address: int, end: Union[int, None] = None):
        if self._skip_function_creation:
            return

        if self._autoanalysis_disabled and not self._fast_func_bounds:
            existing = ida_funcs.get_func(address)
            if existing is not None:
                if existing.start_ea == address:
                    first_end = (
                        address + ida_bytes.get_item_size(address)
                        if ida_bytes.is_code(ida_bytes.get_flags(address))
                        else address
                    )
                    func_end = existing.end_ea
                    if (
                        first_end < func_end
                        and (func_end - address) <= 0x20000
                        and not ida_bytes.is_code(ida_bytes.get_flags(first_end))
                    ):
                        seg = ida_segment.getseg(address)
                        limit = min(func_end, seg.end_ea) if seg is not None else func_end
                        self._deferred_decode_ranges.append((first_end, limit))
                return
        else:
            # Skip functions already created by loaders/autoanalysis (PE .pdata, Mach-O LC_FUNCTION_STARTS, ELF .eh_frame)
            if self._use_fast_func_start:
                if ida_funcs.get_func_start(address) != ida_idaapi.BADADDR:
                    return
            else:
                if ida_funcs.get_func(address) is not None:
                    return

        if not ida_bytes.is_code(ida_bytes.get_flags(address)):
            ida_bytes.del_items(
                address, ida_bytes.DELIT_SIMPLE, 12
            )  # Undefine x bytes which should hopefully be enough for the first instruction
            ida_ua.create_insn(address)  # Create instruction at start

        if self._autoanalysis_disabled and not self._fast_func_bounds:
            if end is not None and 0 < (end - address) <= 0x20000:
                seg = ida_segment.getseg(address)
                limit = min(end, seg.end_ea) if seg is not None else end
                self._decode_range(address, limit)
                if ida_funcs.add_func(address, limit):
                    return
            if ida_funcs.add_func(address, ida_idaapi.BADADDR):
                return
            if end is not None and ida_funcs.add_func(address, end):
                return
        else:
            if ida_funcs.add_func(
                address, end if end is not None else ida_idaapi.BADADDR
            ):
                return

        print(
            f"failed to mark function {hex(address)}-{hex(end) if end is not None else '???'} as function"
        )

    def define_data_array(self, address: int, type: str, count: int):
        self.set_data_type(address, type)

        flags = ida_bytes.get_flags(address)
        if ida_bytes.is_struct(flags):
            opinfo = ida_nalt.opinfo_t()
            ida_bytes.get_opinfo(opinfo, address, 0, flags)
            entrySize = ida_bytes.get_data_elsize(address, flags, opinfo)
            tid = opinfo.tid
        else:
            entrySize = ida_bytes.get_item_size(address)
            tid = ida_idaapi.BADADDR

        ida_bytes.create_data(address, flags, count * entrySize, tid)

    def set_data_type(self, address: int, type: str):
        type += ";"

        info = self._get_type(type)
        if info is None:
            return

        if (
            ida_typeinf.apply_type(
                DEFAULT_TIL, info[0], info[1], address, TINFO_DEFINITE
            )
            is None
        ):
            print(f"set_type({hex(address)}, {type}); failed!")

    def set_function_type(self, address: int, type: str):
        if self._skip_func_types:
            return
        self.set_data_type(address, _normalize_function_signature(type))

    def set_data_comment(self, address: int, cmt: str):
        ida_bytes.set_cmt(address, cmt, False)

    def set_function_comment(self, address: int, cmt: str):
        if self._use_fast_func_start:
            func = ida_funcs.get_func_start(address)
            if func == ida_idaapi.BADADDR:
                return

            ida_funcs.set_func_cmt_ea(func, cmt, True)
        else:
            func = ida_funcs.get_func(address)
            if func is None:
                return

            ida_funcs.set_func_cmt(func, cmt, True)

    def set_data_name(self, address: int, name: str):
        ida_name.set_name(
            address, name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE
        )

    def set_function_name(self, address: int, name: str):
        self.set_data_name(address, name)

    def add_cross_reference(self, from_address: int, to_address: int):
        ida_xref.add_dref(from_address, to_address, ida_xref.XREF_USER | ida_xref.dr_I)

    def import_c_typedef(self, type_def: str):
        ida_typeinf.idc_parse_types(type_def, 0)

    # optional
    def add_function_to_group(self, address: int, group: str):
        if self._skip_dirtree or not FOLDERS_AVAILABLE:
            return

        # enable at your own risk on pre 9.3 - this is slow
        if ida_pro.IDA_SDK_VERSION < 930:
            return

        if group not in self._folders:
            self._folders.add(group)
            self._function_dirtree.mkdir(group)

        name = ida_funcs.get_func_name(address)
        if name is None:
            return

        self._function_dirtree.rename(name, f"{group}/{name}")

    # only required if supports_fake_string_segment == True
    def create_fake_segment(self, name: str, size: int) -> int:
        start = ida_ida.inf_get_max_ea()
        end = start + size

        ida_segment.add_segm(0, start, end, name, "DATA")

        if ida_pro.IDA_SDK_VERSION >= 940:
            segment_info = ida_segment.segment_info_t()
            ida_segment.get_segment_info(segment_info, start)

            segment_info.set_bitness(1 if self._is_32_bit else 2)
            segment_info.set_perm(ida_segment.SEGPERM_READ)

            ida_segment.set_segment_info(segment_info)
        else:
            segment = ida_segment.get_segm_by_name(name)
            segment.bitness = 1 if self._is_32_bit else 2
            segment.perm = ida_segment.SEGPERM_READ
            segment.update()

        return start

    def write_string(self, address: int, value: str) -> int:
        encoded_string = value.encode() + b"\x00"
        string_length = len(encoded_string)
        ida_bytes.put_bytes(address, encoded_string)
        ida_bytes.create_strlit(address, string_length, ida_nalt.STRTYPE_C)
        return string_length

    def write_address(self, address: int, value: int):
        if self._is_32_bit:
            ida_bytes.put_dword(address, value)
        else:
            ida_bytes.put_qword(address, value)


# Status handler


class IDAStatusHandler(BaseStatusHandler):
    def __init__(self):
        self.step = "Initializing"
        self.max_items = 0
        self.current_items = 0
        self.is_batch = bool(getattr(ida_kernwin.cvar, "batch", 0))
        self.start_mono = time.monotonic()
        self.step_start_mono = self.start_mono
        self.last_updated_mono = 0.0
        self._tick = 0
        self._has_active_step = False

    def initialize(self):
        if not self.is_batch:
            ida_kernwin.show_wait_box("Processing")

    def _log_step_done(self):
        if self._has_active_step:
            now = time.monotonic()
            step_elapsed = now - self.step_start_mono
            total_elapsed = now - self.start_mono
            print(
                f"[IL2CPP] Done '{self.step}': {self.current_items}/{self.max_items} "
                f"in {step_elapsed:.2f}s (total {total_elapsed:.2f}s)"
            )

    def update(self, force: bool = False):
        if not force:
            self._tick += 1
            mask = 4095 if self.is_batch else 1023
            if (self._tick & mask) != 0:
                return

        if not self.is_batch and self.was_cancelled():
            raise RuntimeError("Cancelled script.")

        now = time.monotonic()
        interval = 5.0 if self.is_batch else 0.5
        if not force and (now - self.last_updated_mono) < interval:
            return

        self.last_updated_mono = now
        step_elapsed = now - self.step_start_mono
        total_elapsed = now - self.start_mono

        if self.is_batch:
            if self.max_items > 0 and self.current_items > 0:
                print(
                    f"[IL2CPP]   {self.step}: {self.current_items}/{self.max_items} "
                    f"({step_elapsed:.1f}s / total {total_elapsed:.1f}s)"
                )
        else:
            message = f"""
Running IL2CPP script.
Current Step: {self.step}
Progress: {self.current_items}/{self.max_items}
Elapsed: {step_elapsed:.1f}s ({total_elapsed:.1f}s)
"""
            ida_kernwin.replace_wait_box(message)

    def update_step(self, step, max_items=0):
        self._log_step_done()
        print(f"[IL2CPP] Step: {step} ({max_items} items)" if max_items else f"[IL2CPP] Step: {step}")

        self.step = step
        self.max_items = max_items
        self.current_items = 0
        self.step_start_mono = time.monotonic()
        self.last_updated_mono = 0.0
        self._tick = 0
        self._has_active_step = True
        self.update(force=True)

    def update_progress(self, new_progress=1):
        self.current_items += new_progress
        self.update(force=False)

    def was_cancelled(self):
        if self.is_batch:
            return False
        return ida_kernwin.user_cancelled()

    def shutdown(self):
        self._log_step_done()
        if not self.is_batch:
            ida_kernwin.hide_wait_box()


status = IDAStatusHandler()
backend = IDADisassemblerInterface(status)
context = ScriptContext(backend, status)
context.process()

if status.is_batch and os.environ.get("IL2CPP_NO_QEXIT", "") != "1":
    ida_pro.qexit(0)
