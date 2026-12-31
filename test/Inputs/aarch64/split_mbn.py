#!/usr/bin/env python3
# Split a 64-bit little-endian AArch64 ELF into a Qualcomm-style MBN set, to
# test the loader's merge: <stem>.mdt holds the ELF header + program-header
# table (with the section table dropped, as firmware is section-less), and
# <stem>.bNN holds program header N's p_filesz bytes. Synthetic only -- no
# real firmware ships in the tree.
import sys, struct

elf = bytearray(open(sys.argv[1], "rb").read())
stem = sys.argv[2]
assert elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1, "want a 64-bit LE ELF"
(e_phoff,) = struct.unpack_from("<Q", elf, 0x20)
e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)

phs = []
for i in range(e_phnum):
    o = e_phoff + i * e_phentsize
    (p_type,) = struct.unpack_from("<I", elf, o)
    p_offset, = struct.unpack_from("<Q", elf, o + 0x08)
    p_filesz, = struct.unpack_from("<Q", elf, o + 0x20)
    phs.append((p_type, p_offset, p_filesz))

# Drop the section header table: zero e_shoff, e_shnum, e_shstrndx so the
# merged image maps by program headers, the way a stripped trustlet does.
struct.pack_into("<Q", elf, 0x28, 0)
struct.pack_into("<HH", elf, 0x3C, 0, 0)

PT_LOAD = 1
# The .mdt always carries the ELF header and the whole program-header table;
# real ones also carry a hash segment before the first loadable offset.
hdr_end = e_phoff + e_phnum * e_phentsize
loads = [po for (pt, po, pf) in phs if pt == PT_LOAD and pf]
cut = max(hdr_end, min(loads)) if loads else len(elf)
open(stem + ".mdt", "wb").write(elf[:cut])
for i, (pt, po, pf) in enumerate(phs):
    if pf:
        open(stem + (".b0%d" % i if i < 10 else ".b%d" % i), "wb").write(elf[po:po + pf])
