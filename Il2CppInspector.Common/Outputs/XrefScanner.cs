using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Iced.Intel;
using Il2CppInspector.Model;
using Spectre.Console;

namespace Il2CppInspector.Outputs
{
    public static class XrefScanner
    {
        private const uint Magic = 0x52583249; // "I2XR" little-endian
        private const uint FormatVersion = 1;
        private const ulong InvalidPage = 1UL;
        private const int Arm64ChunkBytes = 256 * 1024; // 65,536 instructions per chunk

        private const byte KindOffset = 1; // ida_xref.dr_O
        private const byte KindWrite = 2;  // ida_xref.dr_W
        private const byte KindRead = 3;   // ida_xref.dr_R

        private readonly record struct XrefRecord(ulong From, ulong To, byte Kind);

        private sealed class ExecSectionData
        {
            public required ulong VirtualStart;
            public required byte[] Bytes;
        }

        public static int WriteXrefsToFile(AppModel model, string outputPath)
        {
            var sw = Stopwatch.StartNew();

            if (!collectTargets(model, out var targets, out var minTarget, out var maxTarget))
                return 0;

            var execSections = readExecSections(model);
            if (execSections.Count == 0)
                return 0;

            ulong range = maxTarget - minTarget;
            bool hasGot = collectGotRedirects(model, targets, minTarget, range, out var gotMap, out ulong minGot, out ulong maxGot);
            ulong gotRange = hasGot ? maxGot - minGot : 0;
            string arch = model.Image?.Arch ?? string.Empty;

            List<XrefRecord>[] chunkResults = arch switch
            {
                "ARM64" => scanArm64(execSections, targets, minTarget, range, hasGot, gotMap, minGot, gotRange),
                "x64" => scanX86(64, execSections, collectFunctionStarts(model), targets, minTarget, range, hasGot, gotMap, minGot, gotRange),
                "x86" => scanX86(32, execSections, collectFunctionStarts(model), targets, minTarget, range, hasGot, gotMap, minGot, gotRange),
                _ => []
            };

            if (chunkResults.Length == 0)
                return 0;

            long totalCount = 0;
            foreach (var list in chunkResults)
            {
                if (list != null)
                    totalCount += list.Count;
            }

            if (totalCount == 0)
                return 0;

            uint recordCount = totalCount > uint.MaxValue ? uint.MaxValue : (uint)totalCount;

            string dir = Path.GetDirectoryName(Path.GetFullPath(outputPath))!;
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            using (var fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None, 65536))
            using (var bw = new BinaryWriter(fs))
            {
                bw.Write(Magic);
                bw.Write(FormatVersion);
                bw.Write(recordCount);
                bw.Write(0u); // flags

                Span<byte> recBuf = stackalloc byte[17];
                uint written = 0;
                foreach (var list in chunkResults)
                {
                    if (list == null)
                        continue;

                    foreach (var rec in list)
                    {
                        if (written >= recordCount)
                            break;

                        BinaryPrimitives.WriteUInt64LittleEndian(recBuf, rec.From);
                        BinaryPrimitives.WriteUInt64LittleEndian(recBuf[8..], rec.To);
                        recBuf[16] = rec.Kind;
                        fs.Write(recBuf);
                        written++;
                    }
                }
            }

            sw.Stop();
            string gotInfo = hasGot ? $", {gotMap.Count:N0} GOT slots" : string.Empty;
            AnsiConsole.WriteLine($"[XrefScanner] {arch}: {recordCount:N0} data xrefs -> {Path.GetFileName(outputPath)} in {sw.Elapsed.TotalSeconds:F2}s ({targets.Count:N0} targets{gotInfo})");
            return (int)Math.Min(recordCount, int.MaxValue);
        }

        private static bool collectTargets(AppModel model, out FrozenSet<ulong> targets, out ulong minTarget, out ulong maxTarget)
        {
            var set = new HashSet<ulong>();

            if (!model.StringIndexesAreOrdinals)
            {
                foreach (var va in model.Strings.Keys)
                {
                    if (va != 0)
                        set.Add(va);
                }
            }

            foreach (var t in model.Types.Values)
            {
                if (t.TypeClassAddress != 0 && t.TypeClassAddress != ulong.MaxValue)
                    set.Add(t.TypeClassAddress);
                if (t.TypeRefPtrAddress != 0 && t.TypeRefPtrAddress != ulong.MaxValue)
                    set.Add(t.TypeRefPtrAddress);
            }

            foreach (var m in model.Methods.Values)
            {
                if (m.HasMethodInfo && m.MethodInfoPtrAddress != 0 && m.MethodInfoPtrAddress != ulong.MaxValue)
                    set.Add(m.MethodInfoPtrAddress);
            }

            foreach (var va in model.Fields.Keys)
            {
                if (va != 0)
                    set.Add(va);
            }

            foreach (var va in model.FieldRvas.Keys)
            {
                if (va != 0)
                    set.Add(va);
            }

            var binary = model.Package?.Binary;
            if (binary != null)
            {
                if (binary.CodeRegistrationPointer != 0)
                    set.Add(binary.CodeRegistrationPointer);
                if (binary.MetadataRegistrationPointer != 0)
                    set.Add(binary.MetadataRegistrationPointer);
                if (binary.CodeGenModulePointers != null)
                {
                    foreach (var ptr in binary.CodeGenModulePointers.Values)
                    {
                        if (ptr != 0)
                            set.Add(ptr);
                    }
                }
            }

            if (set.Count == 0)
            {
                targets = FrozenSet<ulong>.Empty;
                minTarget = 0;
                maxTarget = 0;
                return false;
            }

            ulong min = ulong.MaxValue;
            ulong max = 0;
            foreach (var va in set)
            {
                if (va < min) min = va;
                if (va > max) max = va;
            }

            targets = set.ToFrozenSet();
            minTarget = min;
            maxTarget = max;
            return true;
        }

        private static List<ExecSectionData> readExecSections(AppModel model)
        {
            var result = new List<ExecSectionData>();
            var image = model.Image;
            if (image == null || !image.TryGetSections(out var sections) || sections == null)
                return result;

            foreach (var s in sections)
            {
                if (!s.IsExec || s.IsBSS || s.ImageLength <= 0)
                    continue;

                long avail = image.Length - s.ImageStart;
                if (avail <= 0)
                    continue;

                ulong clampedLen = Math.Min((ulong)s.ImageLength, Math.Min(s.VirtualLength, (ulong)avail));
                int len = (int)Math.Min(clampedLen, int.MaxValue);
                if (len <= 0)
                    continue;

                byte[] bytes = image.ReadBytes(s.ImageStart, len);
                if (bytes.Length == 0)
                    continue;

                result.Add(new ExecSectionData
                {
                    VirtualStart = s.VirtualStart,
                    Bytes = bytes
                });
            }

            return result;
        }

        private static bool isGotSectionName(string? name) =>
            name != null && (
                name.Equals(".got", StringComparison.OrdinalIgnoreCase) ||
                name.Equals(".got.plt", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("__got", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("__auth_got", StringComparison.OrdinalIgnoreCase) ||
                name.Equals("__la_symbol_ptr", StringComparison.OrdinalIgnoreCase));

        private static bool collectGotRedirects(
            AppModel model,
            FrozenSet<ulong> targets,
            ulong minTarget,
            ulong targetRange,
            out FrozenDictionary<ulong, ulong> gotMap,
            out ulong minGot,
            out ulong maxGot)
        {
            gotMap = FrozenDictionary<ulong, ulong>.Empty;
            minGot = 0;
            maxGot = 0;

            var image = model.Image;
            if (image == null || !image.TryGetSections(out var rawSections) || rawSections == null)
                return false;

            var allSections = rawSections.ToList();
            var selected = allSections
                .Where(s => !s.IsBSS && s.ImageLength > 0 && isGotSectionName(s.Name))
                .ToList();

            if (selected.Count == 0 && (image.Format ?? string.Empty).StartsWith("ELF", StringComparison.OrdinalIgnoreCase))
            {
                selected = allSections
                    .Where(s => !s.IsExec && !s.IsBSS && s.IsData && s.ImageLength > 0)
                    .ToList();
            }

            if (selected.Count == 0)
                return false;

            int wordSize = model.WordSizeBytes;
            if (wordSize != 4 && wordSize != 8)
                return false;

            var dict = new Dictionary<ulong, ulong>();
            foreach (var s in selected)
            {
                long avail = image.Length - s.ImageStart;
                if (avail <= 0)
                    continue;

                ulong clampedLen = Math.Min((ulong)s.ImageLength, Math.Min(s.VirtualLength, (ulong)avail));
                int len = (int)Math.Min(clampedLen, int.MaxValue);
                if (len < wordSize)
                    continue;

                byte[] bytes = image.ReadBytes(s.ImageStart, len);
                for (int off = 0; off + wordSize <= bytes.Length; off += wordSize)
                {
                    ulong ptr = wordSize == 8
                        ? BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(off, 8))
                        : BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(off, 4));

                    if ((ptr - minTarget) <= targetRange && targets.Contains(ptr))
                    {
                        ulong slotVa = s.VirtualStart + (ulong)off;
                        if (!targets.Contains(slotVa))
                            dict[slotVa] = ptr;
                    }
                }
            }

            if (dict.Count == 0)
                return false;

            ulong min = ulong.MaxValue;
            ulong max = 0;
            foreach (var slotVa in dict.Keys)
            {
                if (slotVa < min) min = slotVa;
                if (slotVa > max) max = slotVa;
            }

            gotMap = dict.ToFrozenDictionary();
            minGot = min;
            maxGot = max;
            return true;
        }

        private static List<ulong> collectFunctionStarts(AppModel model)
        {
            var dict = model.Package?.FunctionAddresses;
            if (dict == null || dict.Count == 0)
                return [];

            var list = new List<ulong>(dict.Count);
            foreach (var va in dict.Keys)
            {
                if (va != 0)
                    list.Add(va);
            }

            list.Sort();
            return list;
        }

        private static List<XrefRecord>[] scanArm64(
            List<ExecSectionData> sections,
            FrozenSet<ulong> targets,
            ulong minTarget,
            ulong range,
            bool hasGot,
            FrozenDictionary<ulong, ulong> gotMap,
            ulong minGot,
            ulong gotRange)
        {
            var chunks = new List<(ExecSectionData Section, int StartOff, int EndOff)>();
            foreach (var sec in sections)
            {
                int total = sec.Bytes.Length & ~3;
                for (int off = 0; off < total; off += Arm64ChunkBytes)
                {
                    int end = Math.Min(off + Arm64ChunkBytes, total);
                    chunks.Add((sec, off, end));
                }
            }

            if (chunks.Count == 0)
                return [];

            var results = new List<XrefRecord>[chunks.Count];

            Parallel.For(0, chunks.Count, i =>
            {
                var (sec, startOff, endOff) = chunks[i];
                byte[] bytes = sec.Bytes;
                ulong sectionVa = sec.VirtualStart;

                var local = new List<XrefRecord>(256);
                var regPage = new ulong[31];
                Array.Fill(regPage, InvalidPage);

                for (int off = startOff; off + 4 <= endOff; off += 4)
                {
                    uint insn = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(off, 4));
                    ulong pc = sectionVa + (ulong)off;

                    // ADRP Xd, imm
                    if ((insn & 0x9F000000u) == 0x90000000u)
                    {
                        uint rd = insn & 0x1Fu;
                        if (rd < 31)
                        {
                            ulong immlo = (insn >> 29) & 0x3u;
                            ulong immhi = (insn >> 5) & 0x7FFFFu;
                            long simm = ((long)(((immhi << 2) | immlo) << 43)) >> 43;
                            regPage[rd] = (pc & ~0xFFFUL) + (ulong)(simm << 12);
                        }
                        continue;
                    }

                    // ADR Xd, imm
                    if ((insn & 0x9F000000u) == 0x10000000u)
                    {
                        uint rd = insn & 0x1Fu;
                        ulong immlo = (insn >> 29) & 0x3u;
                        ulong immhi = (insn >> 5) & 0x7FFFFu;
                        long simm = ((long)(((immhi << 2) | immlo) << 43)) >> 43;
                        ulong target = pc + (ulong)simm;
                        if ((target - minTarget) <= range && targets.Contains(target))
                            local.Add(new XrefRecord(pc, target, KindOffset));
                        if (rd < 31)
                            regPage[rd] = InvalidPage;
                        continue;
                    }

                    // ADD Xd, Xn, #imm12{, LSL #12} (64-bit)
                    if ((insn & 0xFF800000u) == 0x91000000u)
                    {
                        uint rd = insn & 0x1Fu;
                        uint rn = (insn >> 5) & 0x1Fu;
                        ulong imm12 = (insn >> 10) & 0xFFFu;
                        int shift = (int)((insn >> 22) & 1u) * 12;

                        if (rn < 31 && regPage[rn] != InvalidPage)
                        {
                            ulong target = regPage[rn] + (imm12 << shift);
                            if ((target - minTarget) <= range && targets.Contains(target))
                                local.Add(new XrefRecord(pc, target, KindOffset));
                        }

                        if (rd < 31)
                            regPage[rd] = InvalidPage;
                        continue;
                    }

                    // LDR / STR (unsigned immediate offset)
                    if ((insn & 0x3B000000u) == 0x39000000u)
                    {
                        uint size = (insn >> 30) & 3u;
                        uint v = (insn >> 26) & 1u;
                        uint opc = (insn >> 22) & 3u;
                        ulong imm12 = (insn >> 10) & 0xFFFu;
                        uint rn = (insn >> 5) & 0x1Fu;
                        uint rt = insn & 0x1Fu;
                        int scale = (v == 1 && size == 0 && (opc & 2u) != 0) ? 4 : (int)size;

                        if (rn < 31 && regPage[rn] != InvalidPage)
                        {
                            ulong target = regPage[rn] + (imm12 << scale);
                            if ((target - minTarget) <= range && targets.Contains(target))
                            {
                                byte kind = opc == 0u ? KindWrite : KindRead;
                                local.Add(new XrefRecord(pc, target, kind));
                            }
                            else if (hasGot && v == 0 && opc != 0u && (target - minGot) <= gotRange && gotMap.TryGetValue(target, out ulong realTarget))
                            {
                                local.Add(new XrefRecord(pc, realTarget, KindOffset));
                            }
                        }

                        if (v == 0 && opc != 0u && rt < 31)
                            regPage[rt] = InvalidPage;
                        continue;
                    }

                    // LDR literal
                    if ((insn & 0x3B000000u) == 0x18000000u)
                    {
                        ulong imm19 = (insn >> 5) & 0x7FFFFu;
                        long simm = ((long)(imm19 << 45)) >> 45;
                        ulong target = pc + (ulong)(simm << 2);
                        if ((target - minTarget) <= range && targets.Contains(target))
                            local.Add(new XrefRecord(pc, target, KindRead));

                        uint rt = insn & 0x1Fu;
                        if (((insn >> 26) & 1u) == 0 && rt < 31)
                            regPage[rt] = InvalidPage;
                        continue;
                    }

                    // RET
                    if ((insn & 0xFFFFFC1Fu) == 0xD65F0000u)
                    {
                        Array.Fill(regPage, InvalidPage);
                        continue;
                    }

                    // BL / BLR: clear caller-saved registers x0..x18
                    if ((insn & 0xFC000000u) == 0x94000000u || (insn & 0xFFFFFC1Fu) == 0xD63F0000u)
                    {
                        Array.Fill(regPage, InvalidPage, 0, 19);
                        continue;
                    }

                    // MOV Xd, Xm (ORR Xd, XZR, Xm)
                    if ((insn & 0xFFE0FFE0u) == 0xAA0003E0u)
                    {
                        uint rd = insn & 0x1Fu;
                        uint rm = (insn >> 16) & 0x1Fu;
                        if (rd < 31)
                            regPage[rd] = rm < 31 ? regPage[rm] : InvalidPage;
                        continue;
                    }

                    // MOVZ / MOVN / MOVK
                    if ((insn & 0x1F800000u) == 0x12800000u)
                    {
                        uint rd = insn & 0x1Fu;
                        if (rd < 31)
                            regPage[rd] = InvalidPage;
                    }
                }

                results[i] = local;
            });

            return results;
        }

        private static List<XrefRecord>[] scanX86(
            int bitness,
            List<ExecSectionData> sections,
            List<ulong> sortedFuncStarts,
            FrozenSet<ulong> targets,
            ulong minTarget,
            ulong range,
            bool hasGot,
            FrozenDictionary<ulong, ulong> gotMap,
            ulong minGot,
            ulong gotRange)
        {
            var funcRanges = new List<(ExecSectionData Section, int StartOff, int EndOff)>();
            foreach (var sec in sections)
            {
                ulong secStart = sec.VirtualStart;
                ulong secEnd = secStart + (ulong)sec.Bytes.Length;

                int prev = 0;
                int idx = sortedFuncStarts.BinarySearch(secStart);
                if (idx < 0) idx = ~idx;

                for (int i = idx; i < sortedFuncStarts.Count; i++)
                {
                    ulong va = sortedFuncStarts[i];
                    if (va >= secEnd)
                        break;

                    int off = (int)(va - secStart);
                    if (off > prev)
                    {
                        funcRanges.Add((sec, prev, off));
                        prev = off;
                    }
                }

                if (prev < sec.Bytes.Length)
                    funcRanges.Add((sec, prev, sec.Bytes.Length));
            }

            if (funcRanges.Count == 0)
                return [];

            var partitioner = Partitioner.Create(0, funcRanges.Count);
            var partitionBag = new ConcurrentBag<(int FirstIdx, List<XrefRecord> Records)>();

            Parallel.ForEach(partitioner, partRange =>
            {
                var local = new List<XrefRecord>(1024);

                for (int r = partRange.Item1; r < partRange.Item2; r++)
                {
                    var (sec, startOff, endOff) = funcRanges[r];
                    var reader = new ByteArrayCodeReader(sec.Bytes, startOff, endOff - startOff);
                    var decoder = Decoder.Create(bitness, reader, sec.VirtualStart + (ulong)startOff, DecoderOptions.None);
                    ulong endIp = sec.VirtualStart + (ulong)endOff;

                    while (decoder.IP < endIp)
                    {
                        decoder.Decode(out Instruction insn);
                        if (insn.IsInvalid)
                            continue;

                        if (bitness == 64)
                        {
                            if (insn.IsIPRelativeMemoryOperand)
                            {
                                ulong target = insn.IPRelativeMemoryAddress;
                                if ((target - minTarget) <= range && targets.Contains(target))
                                {
                                    byte kind = classifyX86MemoryKind(in insn);
                                    local.Add(new XrefRecord(insn.IP, target, kind));
                                }
                                else if (hasGot && (target - minGot) <= gotRange && gotMap.TryGetValue(target, out ulong realTarget))
                                {
                                    local.Add(new XrefRecord(insn.IP, realTarget, KindOffset));
                                }
                            }
                        }
                        else
                        {
                            int opCount = insn.OpCount;
                            for (int op = 0; op < opCount; op++)
                            {
                                OpKind opKind = insn.GetOpKind(op);
                                if (opKind == OpKind.Memory &&
                                    insn.MemoryBase == Register.None &&
                                    insn.MemoryIndex == Register.None)
                                {
                                    ulong target = insn.MemoryDisplacement32;
                                    if ((target - minTarget) <= range && targets.Contains(target))
                                    {
                                        byte kind = classifyX86MemoryKind(in insn);
                                        local.Add(new XrefRecord(insn.IP, target, kind));
                                    }
                                    else if (hasGot && (target - minGot) <= gotRange && gotMap.TryGetValue(target, out ulong realTarget))
                                    {
                                        local.Add(new XrefRecord(insn.IP, realTarget, KindOffset));
                                    }
                                }
                                else if (opKind == OpKind.Immediate32)
                                {
                                    ulong target = insn.Immediate32;
                                    if ((target - minTarget) <= range && targets.Contains(target))
                                        local.Add(new XrefRecord(insn.IP, target, KindOffset));
                                }
                            }
                        }
                    }
                }

                if (local.Count > 0)
                    partitionBag.Add((partRange.Item1, local));
            });

            var ordered = partitionBag.OrderBy(p => p.FirstIdx).Select(p => p.Records).ToArray();
            return ordered;
        }

        private static byte classifyX86MemoryKind(in Instruction insn)
        {
            if (insn.Mnemonic == Mnemonic.Lea)
                return KindOffset;

            if (insn.Op0Kind == OpKind.Memory && isMemoryWriteMnemonic(insn.Mnemonic))
                return KindWrite;

            return KindRead;
        }

        private static bool isMemoryWriteMnemonic(Mnemonic m) => m switch
        {
            Mnemonic.Mov or Mnemonic.Movaps or Mnemonic.Movups or Mnemonic.Movdqa or Mnemonic.Movdqu or
            Mnemonic.Movss or Mnemonic.Movsd or Mnemonic.Movq or Mnemonic.Movd or
            Mnemonic.Vmovaps or Mnemonic.Vmovups or Mnemonic.Vmovdqa or Mnemonic.Vmovdqu or
            Mnemonic.Vmovss or Mnemonic.Vmovsd or Mnemonic.Vmovq or Mnemonic.Vmovd or
            Mnemonic.Xchg or Mnemonic.Cmpxchg or Mnemonic.Xadd or
            Mnemonic.Add or Mnemonic.Adc or Mnemonic.Sub or Mnemonic.Sbb or
            Mnemonic.And or Mnemonic.Or or Mnemonic.Xor or
            Mnemonic.Inc or Mnemonic.Dec or Mnemonic.Not or Mnemonic.Neg or
            Mnemonic.Shl or Mnemonic.Shr or Mnemonic.Sar or Mnemonic.Rol or Mnemonic.Ror or
            Mnemonic.Bts or Mnemonic.Btr or Mnemonic.Btc or
            Mnemonic.Pop or
            Mnemonic.Seta or Mnemonic.Setae or Mnemonic.Setb or Mnemonic.Setbe or
            Mnemonic.Sete or Mnemonic.Setg or Mnemonic.Setge or Mnemonic.Setl or
            Mnemonic.Setle or Mnemonic.Setne or Mnemonic.Setno or Mnemonic.Setnp or
            Mnemonic.Setns or Mnemonic.Seto or Mnemonic.Setp or Mnemonic.Sets
                => true,
            _ => false
        };
    }
}
