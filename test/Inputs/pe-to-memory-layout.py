"""Rewrites a PE as a dumper writes it from memory: pe-to-memory-layout.py
IN OUT. Every section at its virtual address in the file with its whole
virtual size (zero-filled past the raw data), file alignment = section
alignment, and the file padded to SizeOfImage."""
import struct, sys

d = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', d, 0x3c)[0]
nsec = struct.unpack_from('<H', d, pe + 6)[0]
optsz = struct.unpack_from('<H', d, pe + 20)[0]
opt = pe + 24
salign = struct.unpack_from('<I', d, opt + 32)[0]
size_of_image = struct.unpack_from('<I', d, opt + 56)[0]
out = bytearray(size_of_image)
hdr_end = opt + optsz + 40 * nsec
out[:hdr_end] = d[:hdr_end]
struct.pack_into('<I', out, opt + 36, salign)  # FileAlignment
for i in range(nsec):
    o = opt + optsz + 40 * i
    vs, va, rs, ra = struct.unpack_from('<IIII', d, o + 8)
    out[va:va + min(rs, vs)] = d[ra:ra + min(rs, vs)]
    size = (vs + salign - 1) // salign * salign
    struct.pack_into('<II', out, o + 16, size, va)  # SizeOfRawData, PointerToRawData
open(sys.argv[2], 'wb').write(out)
