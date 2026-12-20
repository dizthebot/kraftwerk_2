# Wraps a statically linked x86-64 ELF executable into a PE32+ image for
# tests (no PE linker needed): every PT_LOAD becomes a section at the same
# virtual address, and every function symbol (and MSVC vftable, ??_7...) is
# exported by name.
#   make-pe-from-elf.py IN.elf OUT.exe [--imports DLL:name,name,...] [--dll]
# --dll marks the image as a DLL.
# With --imports, the 8-byte slots of the array `__kraftwerk_iat` (one
# more, zero, at its end) become that DLL's import address table: code that
# calls through iat[k] calls the k-th name, as MSVC code calls through
# __imp_ slots.
import struct
import sys

imports = None
if len(sys.argv) > 4 and sys.argv[3] == "--imports":
    dll_name, names_list = sys.argv[4].split(":", 1)
    imports = (dll_name, names_list.split(","))

data = open(sys.argv[1], "rb").read()
assert data[:4] == b"\x7fELF" and data[4] == 2, "need a 64-bit ELF"
(e_type, e_machine, e_version, e_entry, e_phoff, e_shoff, e_flags, e_ehsize,
 e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(
    "<HHIQQQIHHHHHH", data, 16)

loads = []
for i in range(e_phnum):
    (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz,
     p_align) = struct.unpack_from("<IIQQQQQQ", data, e_phoff + i * e_phentsize)
    if p_type == 1 and p_memsz:
        loads.append((p_vaddr, p_offset, p_filesz, p_memsz, p_flags))

# Function symbols from .symtab.
shdrs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize)
         for i in range(e_shnum)]
funcs = {}
iat_va = None
for sh in shdrs:
    if sh[1] != 2:  # SHT_SYMTAB
        continue
    strtab = shdrs[sh[6]]
    for off in range(sh[4], sh[4] + sh[5], 24):
        name_off, info, other, shndx, value, size = struct.unpack_from(
            "<IBBHQQ", data, off)
        end = data.index(b"\x00", strtab[4] + name_off)
        sym = data[strtab[4] + name_off:end].decode()
        if sym == "__kraftwerk_iat":
            iat_va = value
        # Functions, and MSVC vftables (data) so tests can name them.
        if not value or not (info & 0xF == 2 or (info & 0xF == 1 and sym.startswith("??_7"))):
            continue
        funcs[sym] = value

PAGE = 0x1000
base = (min(v for v, *_ in loads) - 0x10000) & ~0xFFFF
sections = []
for vaddr, off, filesz, memsz, flags in loads:
    page = vaddr & ~(PAGE - 1)
    pad = vaddr - page
    body = b"\x00" * pad + data[off:off + filesz]
    ch = 0x40000000  # read
    if flags & 1:
        ch |= 0x20000020  # execute, code
    else:
        ch |= 0x00000040  # initialized data
    if flags & 2:
        ch |= 0x80000000  # write
    name = b".text" if flags & 1 else (b".data" if flags & 2 else b".rdata")
    sections.append([name, page - base, pad + memsz, body, ch])
sections.sort(key=lambda s: s[1])
for a, b in zip(sections, sections[1:]):
    assert a[1] + a[2] <= b[1], "segments share a page"

# Export directory in its own section after the others.
end = max(s[1] + s[2] for s in sections)
EDATA = (end + PAGE - 1) & ~(PAGE - 1)
names = sorted(funcs)
n = len(names)
eat, npt, ords = EDATA + 40, EDATA + 40 + 4 * n, EDATA + 40 + 8 * n
strs = ords + 2 * n
blob = bytearray()
name_rvas = []
dll = b"test.exe\x00"
dll_rva = strs
blob += dll
for nm in names:
    name_rvas.append(strs + len(blob))
    blob += nm.encode() + b"\x00"
edata = bytearray(struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, dll_rva, 1, n, n,
                              eat, npt, ords))
for nm in names:
    edata += struct.pack("<I", funcs[nm] - base)
for r in name_rvas:
    edata += struct.pack("<I", r)
for i in range(n):
    edata += struct.pack("<H", i)
edata += blob
sections.append([b".edata", EDATA, len(edata), bytes(edata), 0x40000040])

# Import directory: one descriptor whose IAT is __kraftwerk_iat.
idata_rva = idata_size = 0
if imports:
    assert iat_va is not None, "--imports needs a __kraftwerk_iat array"
    dll_name, inames = imports
    end = max(s[1] + s[2] for s in sections)
    IDATA = (end + PAGE - 1) & ~(PAGE - 1)
    k = len(inames)
    desc = IDATA                      # 2 descriptors (one + terminator)
    ilt = desc + 40                   # k + 1 entries
    hints = ilt + 8 * (k + 1)
    blob = bytearray()
    hint_rvas = []
    for nm in inames:
        hint_rvas.append(hints + len(blob))
        blob += struct.pack("<H", 0) + nm.encode() + b"\x00"
        if len(blob) % 2:
            blob += b"\x00"
    dll_rva = hints + len(blob)
    blob += dll_name.encode() + b"\x00"
    idata = bytearray(struct.pack("<IIIII", ilt, 0, 0, dll_rva, iat_va - base))
    idata += b"\x00" * 20
    for r in hint_rvas:
        idata += struct.pack("<Q", r)
    idata += struct.pack("<Q", 0)
    idata += blob
    sections.append([b".idata", IDATA, len(idata), bytes(idata), 0xC0000040])
    idata_rva, idata_size = IDATA, 40

FILE_ALIGN = 0x200
image_end = max(s[1] + s[2] for s in sections)
size_of_image = (image_end + PAGE - 1) & ~(PAGE - 1)
headers = bytearray(0x400)
headers[0:2] = b"MZ"
struct.pack_into("<I", headers, 0x3C, 0x80)
headers[0x80:0x84] = b"PE\x00\x00"
struct.pack_into("<HHIIIHH", headers, 0x84, 0x8664, len(sections), 0, 0, 0,
                 240, 0x2022 if "--dll" in sys.argv else 0x22)
opt = 0x98
entry = (e_entry - base) if e_entry else (funcs[names[0]] - base if names else 0)
struct.pack_into("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", headers, opt,
                 0x20B, 14, 0, 0, 0, 0, entry, sections[0][1], base,
                 PAGE, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0, size_of_image, 0x400,
                 0, 3, 0x8160, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
struct.pack_into("<II", headers, opt + 112, EDATA, len(edata))  # exports
if idata_rva:
    struct.pack_into("<II", headers, opt + 120, idata_rva, idata_size)  # imports
sh = opt + 240
raw = 0x400
body = bytearray()
for i, (name, rva, vsize, content, ch) in enumerate(sections):
    size = (len(content) + FILE_ALIGN - 1) // FILE_ALIGN * FILE_ALIGN
    struct.pack_into("<8sIIIIIIHHI", headers, sh + 40 * i, name, vsize, rva,
                     size, raw, 0, 0, 0, 0, ch)
    body += content + b"\x00" * (size - len(content))
    raw += size
with open(sys.argv[2], "wb") as f:
    f.write(headers + body)
