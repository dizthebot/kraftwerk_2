"""Writes a Windows minidump of a process that has loaded a PE:
make-minidump.py IN.exe OUT.dmp [ADDR=HEXBYTES ...]. The PE is mapped at
its image base as the loader maps it (headers and sections at their RVAs,
MEM_IMAGE, .text execute-read, writable sections read-write), a private
read-write page at 0x20000000 (the heap), KUSER_SHARED_DATA at 0x7FFE0000
(NtBuildNumber 26100, NtMajorVersion 10), one thread with its TEB at
0x30000000. ADDR=HEXBYTES patches the memory (the process changed it);
@FILE=HEXBYTES takes the address from FILE (hex)."""
import struct, sys

pe_bytes = open(sys.argv[1], 'rb').read()
pe = struct.unpack_from('<I', pe_bytes, 0x3c)[0]
nsec = struct.unpack_from('<H', pe_bytes, pe + 6)[0]
optsz = struct.unpack_from('<H', pe_bytes, pe + 20)[0]
opt = pe + 24
base = struct.unpack_from('<Q', pe_bytes, opt + 24)[0]
size_of_image = struct.unpack_from('<I', pe_bytes, opt + 56)[0]
image = bytearray(size_of_image)
hdr_end = opt + optsz + 40 * nsec
image[:hdr_end] = pe_bytes[:hdr_end]
# Regions: (addr, size, protect, type), and the bytes per address.
PAGE = 0x1000
regions = [(base, PAGE, 0x02, 0x1000000)]
for i in range(nsec):
    o = opt + optsz + 40 * i
    vs, va, rs, ra = struct.unpack_from('<IIII', pe_bytes, o + 8)
    flags = struct.unpack_from('<I', pe_bytes, o + 36)[0]
    image[va:va + min(rs, vs)] = pe_bytes[ra:ra + min(rs, vs)]
    size = (max(vs, 1) + PAGE - 1) // PAGE * PAGE
    prot = 0x20 if flags & 0x20000000 else 0x04 if flags & 0x80000000 else 0x02
    regions.append((base + va, size, prot, 0x1000000))
memory = {base: image}
heap = bytearray(PAGE)
memory[0x20000000] = heap
regions.append((0x20000000, PAGE, 0x04, 0x20000))
kuser = bytearray(PAGE)
struct.pack_into('<I', kuser, 0x260, 26100)   # NtBuildNumber
struct.pack_into('<I', kuser, 0x26c, 10)      # NtMajorVersion
memory[0x7ffe0000] = kuser
regions.append((0x7ffe0000, PAGE, 0x02, 0x20000))
teb = bytearray(2 * PAGE)
struct.pack_into('<Q', teb, 0x30, 0x30000000)
memory[0x30000000] = teb
regions.append((0x30000000, 2 * PAGE, 0x04, 0x20000))
for arg in sys.argv[3:]:
    a, hexbytes = arg.split('=')
    a = int(open(a[1:]).read().strip() if a.startswith('@') else a, 16)
    data = bytes.fromhex(hexbytes)
    for start, buf in memory.items():
        if start <= a and a + len(data) <= start + len(buf):
            buf[a - start:a - start + len(data)] = data
            break
    else:
        sys.exit('no memory at %x' % a)

# Layout: header, directory (5 streams), system info, module list + name,
# thread list, memory info list, memory64 list, then the memory.
streams = []
body = bytearray()
def add(kind, data):
    streams.append((kind, 0, data))
sysinfo = struct.pack('<HHHBBIII', 9, 6, 0, 1, 1, 10, 0, 26100) + bytes(56 - 18)
add(7, sysinfo)
name = 'C:\\test\\dumped.exe'.encode('utf-16-le')
modules = (struct.pack('<I', 1), struct.pack('<QIII', base, size_of_image, 0, 0), name)
add(4, None)  # placed below (needs the name's offset)
threads = struct.pack('<I', 1) + struct.pack('<IIIIQ', 7, 0, 0, 0, 0x30000000) + \
    struct.pack('<QII', 0, 0, 0) + struct.pack('<II', 0, 0)
add(3, threads)
info = struct.pack('<IIQ', 16, 48, len(regions)) + b''.join(
    struct.pack('<QQIIQIIII', a, a, p, 0, s, 0x1000, p, t, 0) for a, s, p, t in regions)
add(16, info)
ranges = sorted(memory.items())
mem64 = struct.pack('<QQ', len(ranges), 0) + b''.join(struct.pack('<QQ', a, len(b)) for a, b in ranges)
add(9, mem64)

off = 32 + 12 * len(streams)
placed = []
for kind, _, data in streams:
    if kind == 4:
        name_off = off + 4 + 108
        mod = modules[0] + modules[1] + struct.pack('<I', name_off) + bytes(108 - 24)
        data = mod + struct.pack('<I', len(name)) + name + b'\0\0'
    placed.append((kind, off, data))
    off += len(data)
mem_off = off
out = bytearray(struct.pack('<4sIIIIIQ', b'MDMP', 0xa793, len(streams), 32, 0, 0, 0))
for kind, o, data in placed:
    out += struct.pack('<III', kind, len(data), o)
for kind, o, data in placed:
    if kind == 9:
        data = bytearray(data)
        struct.pack_into('<Q', data, 8, mem_off)
    out += data
for _, b in ranges:
    out += b
open(sys.argv[2], 'wb').write(out)
