# Fast Headless IDA Workflow

Large Unity IL2CPP binaries (hundreds of megabytes, hundreds of thousands to over a million functions) can take several hours when running full IDA auto-analysis followed by `il2cpp.py`—especially on IDA Pro 9.4/9.5+ when parsing massive C++ headers and hundreds of thousands of method signatures with the `clang` parser.

This fork adds an end-to-end accelerated headless workflow built around precompiled `.til` type libraries, offline parallel Data Xref scanning (`il2cpp_xrefs.bin`), and `-a` headless database generation (`idat -A -a`) that typically cuts database preparation for ~200–500 MB IL2CPP binaries down from hours to **~5–10 minutes** while keeping decompilation (`F5`), Data Xrefs (`X`), function folders (`dirtree`), and the string list (`Shift+F12`) ready immediately upon opening the `.i64`.

---

## Generated Files for IDA

When exporting IDA disassembler metadata (`-m` / `--disassembler IDA` in CLI or **Disassembler Metadata -> IDA** in GUI), the following files are generated in `<output-dir>`:

| File | Purpose |
| --- | --- |
| `il2cpp.py` | Main IDAPython script (loads precompiled `.til`, defines/decodes functions, applies signatures/names/folders, imports `il2cpp_xrefs.bin`, builds string list) |
| `il2cpp.h` | Generated C++ IL2CPP type definitions header |
| `il2cpp.json` | Address map of methods, string literals, TypeInfo/TypeRef/MethodInfo pointers, fields, and APIs |
| `build_til.py` | Companion helper script that compiles `il2cpp.h` into `til/il2cpp.til` via IDA's `tilib` with the exact target triple |
| `il2cpp_xrefs.bin` | Compact binary of precomputed Data Xrefs scanned offline in C# (ARM64 bitmask + GOT scanner, x64/x86 `Iced` decoder) |

---

## Quick Start (4 Steps)

### Step 1: Export IDA Metadata

Using `Il2CppInspector.Redux.CLI`:

```bash
Il2CppInspector.Redux.CLI process <target_binary> <global-metadata.dat> -m -o <output-dir>
```

Common `<target_binary>` inputs:
- **Android (ARM64 ELF)**: `libil2cpp.so`
- **Windows PC (x64 PE)**: `GameAssembly.dll`
- **iOS / macOS (Mach-O)**: `UnityFramework`

This exports `il2cpp.py`, `il2cpp.h`, `il2cpp.json`, `build_til.py`, and scans the executable sections in parallel to emit `il2cpp_xrefs.bin`.

### Step 2: Precompile the `.til` Type Library

Run `build_til.py` and pass your IDA installation directory with `--ida-dir` (or set `IDA_DIR` in your environment). If omitted, `build_til.py` exits cleanly with a prompt reminding you to specify an IDA path.

**Linux:**
```bash
python3 <output-dir>/build_til.py --ida-dir <path/to/ida>
```

**macOS:**
```bash
python3 <output-dir>/build_til.py --ida-dir "/Applications/IDA Professional 9.x.app/Contents/MacOS"
```

**Windows:**
```powershell
python <output-dir>\build_til.py --ida-dir "C:\Program Files\IDA Professional 9.x"
```

This compiles `il2cpp.h` once via `tilib -c -TC -P` into `<output-dir>/til/il2cpp.til` (normally completes in ~20–40s). You can also customize `--header`, `--out`, `--target`, `--keep-errors`, or `--verbose`.

### Step 3: Build the `.i64` Headlessly Without Auto-Analysis (`-A -a`)

Run `idat` in batch mode (`-A`) with initial auto-analysis disabled (`-a`):

```bash
"<path/to/ida>/idat" -A -a \
  -L"<output-dir>/ida_import.log" \
  -S"<output-dir>/il2cpp.py" \
  -o"<output.i64>" \
  "<target_binary>"
```

Wait for `idat` to finish (`il2cpp.py` automatically calls `ida_pro.qexit(0)` in batch mode unless `IL2CPP_NO_QEXIT=1` is set).

### Step 4: Open `<output.i64>` in IDA GUI

Open `<output.i64>` in IDA:
- `il2cpp.til` is automatically copied alongside `<output.i64>` during import so reopening the database always resolves base IL2CPP types cleanly.
- Functions, `.NET` signatures, comments, and `dirtree` folders are populated and full instruction bodies are decoded so `F5` (Hex-Rays decompilation) works immediately without `JUMPOUT(...)`.
- Data Xrefs (`X`) on `StringLiteral_*`, `TypeInfo::*`, `TypeRef::*`, `MethodInfo*`, and metadata fields/registration pointers are already attached.
- The string list (`Shift+F12`) is pre-built and cached in the `.i64`.

---

## Key Optimizations & Architecture Support

1. **Precompiled `.til` Type Library (`build_til.py` + `IDA.py`)**
   - Avoids slow in-process `clang` header parsing inside IDA by compiling `il2cpp.h` once with `tilib` and loading it in ~1s via `ida_typeinf.add_til`.
   - Syncs `il2cpp.til` into the `.i64` directory because IDA stores base `.til` references by name relative to the database directory.

2. **IDA 9.4/9.5+ Parser & Signature Caching Fixes (`IDA.py`)**
   - Fixes the `IDA_SDK_VERSION` check (`>= 940`) so IDA 9.4 and 9.5 switch to the `"legacy"` declaration parser for `idc_parse_decl` (preventing multi-hour hangs) and restore the original parser on finish.
   - Normalizes function signatures before lookup so `_type_cache` reuses parsed prototypes across hundreds of thousands of methods without colliding with SDK macros.

3. **Full Instruction Decoding Under `-a` (`IDA.py`)**
   - Under `-a`, `define_function` decodes instruction ranges `[start, end)` before `add_func` so function bodies are not left as raw data (`JUMPOUT`).
   - For binaries where IDA's loader pre-creates function entries without decoding instructions (such as Windows PE64 `.pdata` unwind tables or ELF `.eh_frame`), decoding loader-created bodies is deferred to `on_finish()`—after all types and names are applied—preventing expensive x64 per-instruction type propagation during `apply_type` while still leaving complete functions ready before xref import and `build_strlist()`.

4. **Offline Parallel Data Xref Scanner (`XrefScanner.cs` -> `il2cpp_xrefs.bin`)**
   - **ARM64 (ELF / Mach-O / NSO)**: Parallel bitmask scanner tracking `ADRP` + `ADD`/`LDR`/`STR`, `ADR`, and `LDR` literal instructions, including indirect loads through relocated `.got` (or stripped ELF data segment) pointer slots.
   - **x64 / x86 (PE / ELF / Mach-O)**: Parallel function-bounded decoding with `Iced.Intel` inspecting RIP-relative operands (x64), direct 32-bit memory/immediate operands (x86), and `.got` slots.
   - Emits a compact binary `il2cpp_xrefs.bin` (`I2XR` v1 header + 17-byte `<QQB` records) and batch-applies them via `ida_xref.add_dref` (typically in a few seconds).

5. **Fast Dirtree & String List (`IDA.py`)**
   - Tracks created `dirtree` folders in a `set` (`O(1)` lookup instead of `O(N^2)` list scans).
   - Pre-builds the IDA string list (`ida_strlist.build_strlist()`) at the end of `on_finish()`.

---

## Environment Variables (`IDA.py` & `build_til.py`)

| Variable | Effect |
| --- | --- |
| `IDA_DIR` | Fallback IDA directory for `build_til.py` when `--ida-dir` is not passed |
| `IL2CPP_SKIP_XREFS=1` | Skip loading `il2cpp_xrefs.bin` in `IDA.py` |
| `IL2CPP_SKIP_STRLIST=1` | Skip `ida_strlist.build_strlist()` in `on_finish()` |
| `IL2CPP_SKIP_DIRTREE=1` | Skip organizing IL2CPP methods into IDA function folders (`dirtree`) |
| `IL2CPP_FAST_FUNC_BOUNDS=1` | Skip instruction decoding inside `define_function` / deferred loader bodies under `-a` |
| `IL2CPP_SKIP_FUNC_CREATION=1` | Skip `define_function` calls completely |
| `IL2CPP_SKIP_FUNC_TYPES=1` | Skip applying C++ function types (`set_function_type`) |
| `IL2CPP_NO_QEXIT=1` | Keep `idat` open after script completion instead of calling `ida_pro.qexit(0)` in batch mode |

---

## Trade-offs vs. Full IDA Auto-Analysis

- **Scope**: All IL2CPP methods, generic instantiations, types, fields, string literals, and Data Xrefs to IL2CPP targets are populated up front. Unrelated native engine functions outside IL2CPP metadata are not auto-analyzed up front (IDA will analyze them on demand when you inspect or decompile them).
- **Direct Code Xrefs (`BL`/`CALL`) inside IL2CPP functions**: Decoded functions allow IDA to resolve calls on inspection/decompilation; if you later want full cross-binary native function discovery, you can still run selective auto-analysis on `.text` inside the opened `.i64`.
