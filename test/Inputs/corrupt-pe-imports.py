"""Damages the import table of a PE file as memory dumps do:
corrupt-pe-imports.py IN OUT MODE. MODE ilt: the first descriptor's lookup
table RVA points outside the image (the IAT still holds the name
references); iat: the lookup table is gone and the IAT holds resolved
addresses; junk: the whole import directory is overwritten."""
import struct, sys

d = bytearray(open(sys.argv[1], 'rb').read())
mode = sys.argv[3]
pe = struct.unpack_from('<I', d, 0x3c)[0]
nsec = struct.unpack_from('<H', d, pe + 6)[0]
optsz = struct.unpack_from('<H', d, pe + 20)[0]
opt = pe + 24
magic = struct.unpack_from('<H', d, opt)[0]
dirs = opt + (112 if magic == 0x20b else 96)
imp_rva, imp_size = struct.unpack_from('<II', d, dirs + 8)
secs = []
for i in range(nsec):
    o = opt + optsz + 40 * i
    vs, va, rs, ra = struct.unpack_from('<IIII', d, o + 8)
    secs.append((va, max(vs, rs), ra))


def off(rva):
    for va, size, ra in secs:
        if va <= rva < va + size:
            return rva - va + ra
    sys.exit('rva %#x not in a section' % rva)


desc = off(imp_rva)
if mode == 'ilt':
    # the IAT as an unbound file has it (a copy of the lookup table)
    ilt = off(struct.unpack_from('<I', d, desc)[0])
    iat = off(struct.unpack_from('<I', d, desc + 16)[0])
    k = 0
    while True:
        v = struct.unpack_from('<Q', d, ilt + 8 * k)[0]
        struct.pack_into('<Q', d, iat + 8 * k, v)
        if v == 0:
            break
        k += 1
    struct.pack_into('<I', d, desc, 0x7006520a)
elif mode == 'iat':
    iat = off(struct.unpack_from('<I', d, desc + 16)[0])
    struct.pack_into('<I', d, desc, 0)
    for k in range(4):
        if struct.unpack_from('<Q', d, iat + 8 * k)[0] == 0:
            break
        struct.pack_into('<Q', d, iat + 8 * k, 0x7ffe12340000 + 0x10 * k)
elif mode == 'junk':
    for k in range(imp_size):
        d[desc + k] = (k * 37 + 11) & 0xff
open(sys.argv[2], 'wb').write(d)
