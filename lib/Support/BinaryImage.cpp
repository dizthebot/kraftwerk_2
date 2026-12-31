#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Support/MiniDump.h"

#include <set>

#include "llvm/Object/Archive.h"
#include "llvm/Object/COFF.h"
#include "llvm/Object/COFFImportFile.h"
#include "llvm/Object/ELFObjectFile.h"
#include "llvm/Object/MachO.h"
#include "llvm/Object/MachOUniversal.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/ADT/SmallString.h"

#include <functional>
#include "llvm/BinaryFormat/Magic.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Object/ObjectFile.h"

#include "llvm/ADT/STLExtras.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/MemoryBuffer.h"

#include <Zydis/Zydis.h>
#include <cstring>

#include <algorithm>

using namespace llvm;
using namespace llvm::object;

static std::string &preferredSliceName() {
  static std::string name;
  return name;
}
void kraftwerk::BinaryImage::setPreferredSlice(StringRef arch) {
  preferredSliceName() = arch.str();
}
static std::string &preferredDumpModuleName() {
  static std::string name;
  return name;
}
void kraftwerk::BinaryImage::setPreferredDumpModule(StringRef name) {
  preferredDumpModuleName() = name.str();
}

Expected<std::vector<uint8_t>>
kraftwerk::BinaryImage::moduleImageFromDump(const MiniDump &dump, StringRef module) {
  const MiniDump::Module *mod = nullptr;
  if (module.empty())
    mod = dump.mainModule();
  else
    for (const MiniDump::Module &m : dump.modules())
      if (m.name().equals_insensitive(module) || StringRef(m.path).equals_insensitive(module))
        mod = &m;
  if (!mod) {
    std::vector<std::string> names;
    for (const MiniDump::Module &m : dump.modules())
      names.push_back(m.name().str());
    return createStringError(std::errc::invalid_argument,
                             module.empty() ? "the dump lists no modules"
                                            : ("no module '" + module.str() + "' in the dump (it has " +
                                               llvm::join(names, ", ") + ")")
                                                  .c_str());
  }
  ArrayRef<uint8_t> head = dump.bytes(mod->base, 0x200);
  auto u16 = [](const uint8_t *p) { return uint32_t(p[0]) | uint32_t(p[1]) << 8; };
  auto u32 = [](const uint8_t *p) {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
  };
  if (head.size() < 0x40 || head[0] != 'M' || head[1] != 'Z')
    return createStringError(std::errc::invalid_argument,
                             "the dump has no PE header of %s at 0x%s", mod->name().str().c_str(),
                             utohexstr(mod->base).c_str());
  uint32_t nt = u32(head.data() + 0x3c);
  ArrayRef<uint8_t> ntHead = dump.bytes(mod->base + nt, 24 + 0xf0);
  if (ntHead.size() < 24 + 0x70 || u32(ntHead.data()) != 0x4550)
    return createStringError(std::errc::invalid_argument, "%s: no PE signature in the dump",
                             mod->name().str().c_str());
  uint32_t nSecs = u16(ntHead.data() + 6), optSize = u16(ntHead.data() + 20);
  uint32_t magic = u16(ntHead.data() + 24);
  uint32_t sizeOfImage = u32(ntHead.data() + 24 + 56);
  uint64_t size = std::max<uint64_t>(mod->size, sizeOfImage);
  if (!size || size > (uint64_t(4) << 30))
    return createStringError(std::errc::invalid_argument, "%s: implausible image size",
                             mod->name().str().c_str());
  // Every page of the module the dump holds; the rest stays zero.
  std::vector<uint8_t> img(size, 0);
  for (uint64_t a = 0; a < size;) {
    ArrayRef<uint8_t> b = dump.bytesAt(mod->base + a);
    if (b.empty()) {
      a = (a | 0xfff) + 1;
      continue;
    }
    uint64_t n = std::min<uint64_t>(b.size(), size - a);
    std::copy(b.begin(), b.begin() + n, img.begin() + a);
    a += n;
  }
  uint64_t opt = nt + 24, secs = opt + optSize;
  if (secs + uint64_t(nSecs) * 40 > size)
    return createStringError(std::errc::invalid_argument, "%s: section table outside the image",
                             mod->name().str().c_str());
  auto put32 = [&](uint64_t off, uint32_t v) {
    for (unsigned k = 0; k < 4; ++k)
      img[off + k] = uint8_t(v >> (8 * k));
  };
  // ImageBase: where the process had it.
  if (magic == 0x20b) {
    put32(opt + 24, uint32_t(mod->base));
    put32(opt + 28, uint32_t(mod->base >> 32));
  } else {
    put32(opt + 28, uint32_t(mod->base));
  }
  // The certificate directory is a file offset, meaningless here.
  uint64_t dirs = opt + (magic == 0x20b ? 112 : 96);
  if (optSize >= (magic == 0x20b ? 112 : 96) + 5 * 8)
    put32(dirs + 4 * 8, 0), put32(dirs + 4 * 8 + 4, 0);
  // Sections at their virtual addresses, all their bytes in the "file".
  for (uint32_t k = 0; k < nSecs; ++k) {
    uint64_t sh = secs + uint64_t(k) * 40;
    uint32_t vsize = u32(img.data() + sh + 8), va = u32(img.data() + sh + 12);
    uint32_t rawSize = u32(img.data() + sh + 16);
    uint32_t len = std::max(vsize, rawSize);
    if (va >= size)
      len = 0;
    else
      len = uint32_t(std::min<uint64_t>(len, size - va));
    put32(sh + 16, len);
    put32(sh + 20, len ? va : 0);
    if (!vsize)
      put32(sh + 8, len);
  }
  return img;
}

namespace kraftwerk {

static void addSection(BinaryImage::Segment &seg, const SectionRef &sec) {
  seg.addr = sec.getAddress();
  seg.executable = sec.isText();
  seg.writable = sec.isData() || sec.isBSS();
  seg.bytes.assign(sec.getSize(), 0);
  if (!sec.isBSS() && !sec.isVirtual())
    if (auto contents = sec.getContents())
      std::copy(contents->begin(), contents->end(), seg.bytes.begin());
}

/// Where an ELF file without usable section headers puts what it was linked
/// at (see mapProgramHeaders).
struct LoadedRange {
  uint64_t linked, size, at;
};

/// Maps the PT_LOAD segments of an ELF file that has no section headers
/// (firmware, `strip --strip-sections`) and applies the relocations its
/// dynamic segment lists. Firmware may be linked at 0 with the place it is
/// loaded to in p_paddr only: when a segment has p_vaddr 0 and a p_paddr, all
/// are put at their p_paddr. (Not that one alone: code finds its data by the
/// distance between segments.) `bias` is added to every address.
template <class ELFT>
static std::vector<LoadedRange>
mapProgramHeaders(const ELFFile<ELFT> &elf, BinaryImage::Arch arch,
                  std::vector<BinaryImage::Segment> &segs,
                  std::map<uint64_t, std::string> &imports,
                  std::vector<std::string> &notes, uint64_t bias = 0) {
  using Arch = BinaryImage::Arch;
  std::vector<LoadedRange> ranges;
  auto headers = elf.program_headers();
  if (!headers) {
    consumeError(headers.takeError());
    return ranges;
  }
  auto isLoaded = [](const typename ELFT::Phdr &ph) {
    return ph.p_type == ELF::PT_LOAD && (ph.p_memsz || ph.p_filesz);
  };
  const bool physical = llvm::any_of(*headers, [&](const auto &ph) {
    return isLoaded(ph) && !ph.p_vaddr && ph.p_paddr;
  });
  const uint64_t inFile = elf.getBufSize();
  // The most zero-fill (bss) to add across all segments: a crafted p_memsz is
  // arbitrary, so this bounds what one file can allocate. Real firmware needs
  // under a megabyte; a generous cap keeps a damaged header from exhausting
  // memory (and many such loads at once with it).
  uint64_t zeros = uint64_t(64) << 20;
  bool cutOff = false;
  for (const auto &ph : *headers) {
    if (!isLoaded(ph))
      continue;
    const uint64_t offset = ph.p_offset, want = ph.p_filesz;
    const uint64_t have =
        offset < inFile ? std::min(want, inFile - offset) : 0;
    uint64_t rest = std::max<uint64_t>(ph.p_memsz, want) - have;
    cutOff |= have != want || rest > zeros;
    rest = std::min(rest, zeros);
    zeros -= rest;
    if (!(have + rest))
      continue;
    BinaryImage::Segment seg;
    seg.addr = (physical && ph.p_paddr ? ph.p_paddr : ph.p_vaddr) + bias;
    seg.name = ".seg" + std::to_string(ranges.size());
    seg.executable = ph.p_flags & ELF::PF_X;
    seg.writable = ph.p_flags & ELF::PF_W;
    seg.fileOffset = have ? offset : 0;
    seg.fileSize = have;
    seg.bytes.assign(elf.base() + (have ? offset : 0),
                     elf.base() + (have ? offset + have : 0));
    seg.bytes.resize(have + rest, 0);
    ranges.push_back({ph.p_vaddr, have + rest, seg.addr});
    segs.push_back(std::move(seg));
  }
  if (ranges.empty())
    return ranges;
  notes.push_back("no section headers: " + std::to_string(ranges.size()) +
                  " segments mapped from the program headers" +
                  (physical ? ", at their physical addresses" : "") +
                  (cutOff ? " (some larger than the file or 1 GiB: cut off)"
                          : ""));

  auto placed = [&](uint64_t linked) {
    for (const LoadedRange &r : ranges)
      if (linked >= r.linked && linked - r.linked < r.size)
        return r.at + (linked - r.linked);
    return linked + (ranges.front().at - ranges.front().linked); // an end
  };
  // `size` bytes at a linked address, or null.
  auto bytesAt = [&](uint64_t linked, uint64_t size) -> uint8_t * {
    const uint64_t at = placed(linked);
    for (BinaryImage::Segment &seg : segs)
      if (at >= seg.addr && at - seg.addr < seg.bytes.size() &&
          size <= seg.bytes.size() - (at - seg.addr))
        return seg.bytes.data() + (at - seg.addr);
    return nullptr;
  };
  // Read by hand: ELFFile::dynamicEntries refuses a table with anything after
  // its end mark, which firmware has.
  std::map<uint64_t, uint64_t> tags;
  for (const auto &ph : *headers) {
    if (ph.p_type != ELF::PT_DYNAMIC)
      continue;
    using Dyn = typename ELFT::Dyn;
    const uint64_t offset = ph.p_offset, size = ph.p_filesz;
    for (uint64_t at = 0; at + sizeof(Dyn) <= size && offset < inFile &&
                          at + sizeof(Dyn) <= inFile - offset;
         at += sizeof(Dyn)) {
      Dyn entry;
      std::memcpy(&entry, elf.base() + offset + at, sizeof(entry));
      if (entry.getTag() == ELF::DT_NULL)
        break;
      tags.try_emplace(uint64_t(entry.getTag()), uint64_t(entry.getVal()));
    }
  }
  auto tag = [&](uint64_t which) {
    auto it = tags.find(which);
    return it == tags.end() ? uint64_t(0) : it->second;
  };
  using Word = typename ELFT::uint; // a pointer, in the file's byte order
  auto read = [](const uint8_t *from) {
    return support::endian::read<Word, ELFT::Endianness>(from);
  };
  auto write = [](uint8_t *to, uint64_t value) {
    support::endian::write<Word, ELFT::Endianness>(to, Word(value));
  };
  unsigned relative = 0, absolute = 0, globDat = 0, jumpSlot = 0;
  switch (arch) {
  case Arch::X86_64:
    relative = ELF::R_X86_64_RELATIVE, absolute = ELF::R_X86_64_64;
    globDat = ELF::R_X86_64_GLOB_DAT, jumpSlot = ELF::R_X86_64_JUMP_SLOT;
    break;
  case Arch::X86_32:
    relative = ELF::R_386_RELATIVE, absolute = ELF::R_386_32;
    globDat = ELF::R_386_GLOB_DAT, jumpSlot = ELF::R_386_JUMP_SLOT;
    break;
  case Arch::AArch64:
    relative = ELF::R_AARCH64_RELATIVE, absolute = ELF::R_AARCH64_ABS64;
    globDat = ELF::R_AARCH64_GLOB_DAT, jumpSlot = ELF::R_AARCH64_JUMP_SLOT;
    break;
  case Arch::ARM:
    relative = ELF::R_ARM_RELATIVE, absolute = ELF::R_ARM_ABS32;
    globDat = ELF::R_ARM_GLOB_DAT, jumpSlot = ELF::R_ARM_JUMP_SLOT;
    break;
  case Arch::RISCV64:
  case Arch::RISCV32:
    relative = ELF::R_RISCV_RELATIVE;
    absolute = ELFT::Is64Bits ? ELF::R_RISCV_64 : ELF::R_RISCV_32;
    globDat = absolute, jumpSlot = ELF::R_RISCV_JUMP_SLOT;
    break;
  default:
    return ranges;
  }
  auto apply = [&](uint64_t offset, unsigned type, unsigned symbol,
                   std::optional<uint64_t> given) {
    uint8_t *slot = bytesAt(offset, sizeof(Word));
    if (!slot)
      return;
    // The addend: with the relocation, or in the slot.
    const uint64_t addend = given ? *given : read(slot);
    if (type == relative) {
      write(slot, placed(addend));
      return;
    }
    if (type != absolute && type != globDat && type != jumpSlot)
      return;
    using Sym = typename ELFT::Sym;
    const uint8_t *entry =
        bytesAt(tag(ELF::DT_SYMTAB) + uint64_t(symbol) * sizeof(Sym),
                sizeof(Sym));
    if (!symbol || !tag(ELF::DT_SYMTAB) || !entry)
      return;
    Sym sym;
    std::memcpy(&sym, entry, sizeof(Sym));
    if (sym.st_shndx != ELF::SHN_UNDEF) {
      write(slot, placed(sym.st_value) + (type == absolute ? addend : 0));
      return;
    }
    std::string name;
    if (tag(ELF::DT_STRTAB))
      for (uint64_t at = tag(ELF::DT_STRTAB) + sym.st_name; name.size() < 4096;
           ++at) {
        const uint8_t *c = bytesAt(at, 1);
        if (!c || !*c)
          break;
        name.push_back(char(*c));
      }
    if (!name.empty())
      imports[placed(offset)] = name;
  };
  auto applyTable = [&](uint64_t table, uint64_t size, bool addends) {
    using Rel = typename ELFT::Rel;
    using Rela = typename ELFT::Rela;
    const uint64_t each = addends ? sizeof(Rela) : sizeof(Rel);
    for (uint64_t i = 0; table && i < size / each; ++i) {
      const uint8_t *from = bytesAt(table + i * each, each);
      if (!from)
        return;
      if (addends) {
        Rela r;
        std::memcpy(&r, from, sizeof(r));
        apply(r.r_offset, r.getType(false), r.getSymbol(false),
              uint64_t(int64_t(r.r_addend)));
      } else {
        Rel r;
        std::memcpy(&r, from, sizeof(r));
        apply(r.r_offset, r.getType(false), r.getSymbol(false), std::nullopt);
      }
    }
  };
  applyTable(tag(ELF::DT_RELA), tag(ELF::DT_RELASZ), true);
  applyTable(tag(ELF::DT_REL), tag(ELF::DT_RELSZ), false);
  applyTable(tag(ELF::DT_JMPREL), tag(ELF::DT_PLTRELSZ),
             tag(ELF::DT_PLTREL) == ELF::DT_RELA);
  // Packed relative relocations: an address, then bitmaps of the words
  // after it.
  uint64_t next = 0;
  for (uint64_t i = 0;
       tag(ELF::DT_RELR) && i < tag(ELF::DT_RELRSZ) / sizeof(Word); ++i) {
    const uint8_t *from =
        bytesAt(tag(ELF::DT_RELR) + i * sizeof(Word), sizeof(Word));
    if (!from)
      break;
    const uint64_t entry = read(from);
    if (!(entry & 1)) {
      apply(entry, relative, 0, std::nullopt);
      next = entry + sizeof(Word);
      continue;
    }
    for (unsigned bit = 1; bit < 8 * sizeof(Word); ++bit)
      if (entry >> bit & 1)
        apply(next + (bit - 1) * sizeof(Word), relative, 0, std::nullopt);
    next += (8 * sizeof(Word) - 1) * sizeof(Word);
  }
  return ranges;
}

/// What an ELF file inside a segment adds to the image.
struct EmbeddedElf {
  std::vector<BinaryImage::Segment> segs;
  std::map<uint64_t, std::string> imports;
  std::vector<std::pair<uint64_t, uint64_t>> relro;
  uint64_t offset = 0; // in the segment
  uint64_t entry = 0;
};

/// The AArch64 ELF programs inside `outer`, a read-only segment of firmware
/// that packs payloads (each is loaded elsewhere at run time). Their code
/// finds its data by page (adrp), so it reads right only where the pages are
/// as linked: not in the packed file. Position-independent ones are put at
/// free addresses after `segs`, the others where they are linked.
static std::vector<EmbeddedElf>
mapEmbeddedElfs(const BinaryImage::Segment &outer,
                const std::vector<BinaryImage::Segment> &segs) {
  constexpr uint64_t kAlign = uint64_t(1) << 20;   // between programs
  constexpr uint64_t kMostMemory = uint64_t(64) << 20; // of all of them
  constexpr size_t kMost = 16;
  std::vector<EmbeddedElf> found;
  std::vector<std::pair<uint64_t, uint64_t>> taken;
  uint64_t end = 0, memory = 0;
  auto take = [&](const BinaryImage::Segment &s) {
    taken.push_back({s.addr, s.addr + s.bytes.size()});
    end = std::max(end, s.addr + s.bytes.size());
  };
  for (const BinaryImage::Segment &s : segs)
    take(s);
  const StringRef all(reinterpret_cast<const char *>(outer.bytes.data()),
                      outer.bytes.size());
  const StringRef magic("\x7f" "ELF\x02\x01\x01", 7); // 64-bit, little-endian
  for (size_t at = all.find(magic); at != StringRef::npos && found.size() < kMost;) {
    const size_t here = at;
    at = all.find(magic, here + 1);
    auto elf = ELFFile<ELF64LE>::create(all.drop_front(here));
    if (!elf) {
      consumeError(elf.takeError());
      continue;
    }
    const auto &header = elf->getHeader();
    const bool movable = header.e_type == ELF::ET_DYN;
    if (header.e_machine != ELF::EM_AARCH64 ||
        !(movable || header.e_type == ELF::ET_EXEC))
      continue;
    auto headers = elf->program_headers();
    if (!headers) {
      consumeError(headers.takeError());
      continue;
    }
    // Complete, with code, and of a size to allocate.
    const uint64_t inFile = elf->getBufSize();
    uint64_t fileEnd = 0, need = 0;
    bool code = false, sound = true;
    for (const auto &ph : *headers) {
      if (ph.p_type != ELF::PT_LOAD)
        continue;
      sound &= ph.p_offset <= inFile && ph.p_filesz <= inFile - ph.p_offset &&
               ph.p_filesz <= ph.p_memsz && ph.p_memsz <= kMostMemory &&
               ph.p_vaddr <= (uint64_t(1) << 48);
      if (!sound)
        break;
      fileEnd = std::max<uint64_t>(fileEnd, ph.p_offset + ph.p_filesz);
      need += ph.p_memsz;
      code |= (ph.p_flags & ELF::PF_X) && ph.p_filesz;
      sound &= need <= kMostMemory;
    }
    if (!sound || !code || memory + need > kMostMemory)
      continue;
    EmbeddedElf e;
    e.offset = here;
    const uint64_t bias = movable ? alignTo(end, kAlign) : 0;
    std::vector<std::string> unused;
    mapProgramHeaders(*elf, BinaryImage::Arch::AArch64, e.segs, e.imports,
                      unused, bias);
    const bool isFree = llvm::none_of(e.segs, [&](const auto &s) {
      return llvm::any_of(taken, [&](auto range) {
        return s.addr < range.second && range.first < s.addr + s.bytes.size();
      });
    });
    if (e.segs.empty() || !isFree)
      continue;
    const std::string prefix = outer.name + ".elf" + std::to_string(found.size());
    for (BinaryImage::Segment &s : e.segs) {
      s.name = prefix + s.name;
      if (s.fileSize)
        s.fileOffset += outer.fileOffset + here;
      take(s);
    }
    for (const auto &ph : *headers)
      if (ph.p_type == ELF::PT_GNU_RELRO)
        e.relro.push_back({ph.p_vaddr + bias, ph.p_vaddr + ph.p_memsz + bias});
    if (header.e_entry)
      e.entry = header.e_entry + bias;
    memory += need;
    found.push_back(std::move(e));
    at = all.find(magic, here + std::max<uint64_t>(fileEnd, 1));
  }
  return found;
}

/// A copy of the PE file `in` with every data directory whose range does
/// not fit in SizeOfImage cleared, or null if nothing needed clearing.
static std::unique_ptr<MemoryBuffer> sanitizePE(const MemoryBuffer &in) {
  StringRef d = in.getBuffer();
  auto rd16 = [&](size_t o) { return support::endian::read16le(d.data() + o); };
  auto rd32 = [&](size_t o) { return support::endian::read32le(d.data() + o); };
  if (d.size() < 0x40 || !d.starts_with("MZ"))
    return nullptr;
  size_t pe = rd32(0x3c);
  if (pe + 24 + 112 > d.size() || d.substr(pe, 4) != StringRef("PE\0\0", 4))
    return nullptr;
  size_t opt = pe + 24;
  bool plus = rd16(opt) == COFF::PE32Header::PE32_PLUS;
  size_t numOff = opt + (plus ? 108 : 92);
  if (numOff + 4 > d.size())
    return nullptr;
  uint32_t sizeOfImage = rd32(opt + 56);
  uint32_t num = std::min<uint32_t>(rd32(numOff), 16);
  auto out = WritableMemoryBuffer::getNewUninitMemBuffer(d.size(),
                                                         in.getBufferIdentifier());
  std::memcpy(out->getBufferStart(), d.data(), d.size());
  bool changed = false;
  for (uint32_t i = 0; i < num; ++i) {
    size_t e = numOff + 4 + 8 * i;
    if (e + 8 > d.size())
      break;
    uint64_t rva = rd32(e), size = rd32(e + 4);
    // The security directory holds a file offset, not an RVA.
    if (i == COFF::CERTIFICATE_TABLE || rva + size <= sizeOfImage)
      continue;
    std::memset(out->getBufferStart() + e, 0, 8);
    changed = true;
  }
  if (!changed)
    return nullptr;
  return out;
}

uint64_t BinaryImage::loadBase() const {
  if (peBase)
    return peBase;
  return segs.empty() ? 0 : segs.front().addr & ~0xFFFFull;
}

/// The name an ELF file embedded in firmware gives its segments
/// (".seg2.elfN" of ".seg2.elfN.segM"); empty for the image's own segments.
static StringRef embeddedProgram(StringRef segment) {
  auto [program, last] = segment.rsplit('.');
  return last.starts_with("seg") && program.contains(".elf") ? program
                                                             : StringRef();
}

uint64_t BinaryImage::programBase(uint64_t addr) const {
  StringRef program;
  for (const Segment &s : segs)
    if (addr >= s.addr && addr < s.addr + s.bytes.size())
      program = embeddedProgram(s.name);
  // The image's own sections and segments share its base.
  if (program.empty())
    return loadBase();
  uint64_t lo = UINT64_MAX;
  for (const Segment &s : segs)
    if (embeddedProgram(s.name) == program)
      lo = std::min(lo, s.addr);
  return lo;
}

/// PE function starts: exports and the x64 exception directory (.pdata).
/// Chained unwind entries describe split-off parts of a function (cold code,
/// funclets), not entries, and are skipped.
void BinaryImage::addPEFunctions(BinaryImage &img, const COFFObjectFile &coff) {
  uint64_t base = coff.getImageBase();
  img.peBase = base;
  for (const ExportDirectoryEntryRef &e : coff.export_directories()) {
    bool fwd = false;
    uint32_t rva = 0, ordinal = 0;
    StringRef name;
    Export ex;
    if (!errorToBool(e.getSymbolName(name)))
      ex.name = name.str();
    if (!errorToBool(e.getOrdinal(ordinal)))
      ex.ordinal = ordinal;
    if (!errorToBool(e.isForwarder(fwd)) && fwd) {
      StringRef to;
      if (!errorToBool(e.getForwardTo(to)))
        ex.forwarder = to.str();
      img.exportList.push_back(std::move(ex));
      continue;
    }
    if (errorToBool(e.getExportRVA(rva)) || rva == 0)
      continue;
    ex.addr = base + rva;
    img.exportList.push_back(std::move(ex));
    if (!errorToBool(e.getSymbolName(name)) && !name.empty() &&
        img.symbols.try_emplace(name, base + rva).second)
      img.byAddr.push_back({base + rva, name.str()});
    img.funcs.push_back(base + rva);
  }
  // The Control Flow Guard pointers, security cookie, and function table.
  auto guard = [&](auto *lc) {
    if (!lc)
      return;
    using LC = std::remove_pointer_t<decltype(lc)>;
    if (lc->Size >= offsetof(LC, SecurityCookie) + sizeof(lc->SecurityCookie))
      img.peSecurityCookie = lc->SecurityCookie;
    if (lc->Size >= offsetof(LC, GuardCFCheckFunction) + sizeof(lc->GuardCFCheckFunction))
      img.peGuardCheck = lc->GuardCFCheckFunction;
    if (lc->Size >= offsetof(LC, GuardCFCheckDispatch) + sizeof(lc->GuardCFCheckDispatch))
      img.peGuardDispatch = lc->GuardCFCheckDispatch;
    if (lc->Size < offsetof(LC, GuardFlags) + 4)
      return;
    if (!lc->GuardCFFunctionTable || !lc->GuardCFFunctionCount || lc->GuardCFFunctionCount > 10000000)
      return;
    img.peGuardTable = lc->GuardCFFunctionTable;
    img.peGuardCount = lc->GuardCFFunctionCount;
    img.peGuardStride = 4 + ((uint32_t(lc->GuardFlags) >> 28) & 0xf);
  };
  if (coff.is64())
    guard(coff.getLoadConfig64());
  else
    guard(coff.getLoadConfig32());
  const data_directory *dir = coff.getDataDirectory(COFF::EXCEPTION_TABLE);
  if (!dir || dir->Size == 0 || coff.getMachine() != COFF::IMAGE_FILE_MACHINE_AMD64)
    return;
  img.peExceptionRVA = dir->RelativeVirtualAddress;
  img.peExceptionSize = dir->Size;
  img.addExceptionTableFunctions();
}

void BinaryImage::addExceptionTableFunctions() {
  if (!peBase || !peExceptionRVA || !peExceptionSize)
    return;
  auto read32 = [&](uint64_t addr) -> std::optional<uint32_t> {
    ArrayRef<uint8_t> b = bytesAt(addr);
    if (b.size() < 4)
      return std::nullopt;
    return support::endian::read32le(b.data());
  };
  bool added = false;
  for (uint32_t off = 0; off + 12 <= peExceptionSize; off += 12) {
    uint64_t ent = peBase + peExceptionRVA + off;
    auto begin = read32(ent), unwind = read32(ent + 8);
    if (!begin || !unwind || *begin == 0)
      continue;
    // UNWIND_INFO byte 0: version (3 bits), flags (5 bits).
    ArrayRef<uint8_t> ui = bytesAt(peBase + (*unwind & ~1u));
    if (!ui.empty() && ((ui[0] >> 3) & 0x4 /*UNW_FLAG_CHAININFO*/))
      continue;
    funcs.push_back(peBase + *begin);
    added = true;
  }
  if (added) {
    std::sort(funcs.begin(), funcs.end());
    funcs.erase(std::unique(funcs.begin(), funcs.end()), funcs.end());
  }
}

std::vector<uint64_t> BinaryImage::guardFunctions() const {
  std::vector<uint64_t> out;
  if (!peBase || !peGuardTable)
    return out;
  for (uint64_t i = 0; i < peGuardCount; ++i) {
    ArrayRef<uint8_t> b = bytesAt(peGuardTable + i * peGuardStride);
    if (b.size() < 4)
      break;
    uint64_t a = peBase + support::endian::read32le(b.data());
    if (isExecutable(a))
      out.push_back(a);
  }
  return out;
}

std::optional<uint64_t> BinaryImage::unwindInfoFor(uint64_t func) const {
  if (!peBase || !peExceptionRVA || !peExceptionSize || func < peBase)
    return std::nullopt;
  uint64_t rva = func - peBase;
  // Sorted by start address (the loader requires it): a binary search.
  uint32_t lo = 0, hi = peExceptionSize / 12;
  while (lo < hi) {
    uint32_t mid = (lo + hi) / 2;
    ArrayRef<uint8_t> b = bytesAt(peBase + peExceptionRVA + uint64_t(mid) * 12);
    if (b.size() < 12)
      return std::nullopt;
    uint32_t begin = support::endian::read32le(b.data());
    if (begin == rva)
      return peBase + (support::endian::read32le(b.data() + 8) & ~1u);
    if (begin < rva)
      lo = mid + 1;
    else
      hi = mid;
  }
  return std::nullopt;
}

Expected<BinaryImage> BinaryImage::load(StringRef path) {
  auto img = loadFile(path);
  if (img)
    img->source = path.str();
  return img;
}

/// A Qualcomm split MBN: `path` is a `.mdt` that holds the ELF header and the
/// program-header table, and each loadable segment lives in a sibling file
/// `<stem>.bNN` (program header N's p_filesz bytes, to drop at its p_offset).
/// Rebuilds one ELF image in memory. nullptr when this is not a split set
/// (no `<stem>.b00` sibling, or `mdt` is not a 64-bit little-endian ELF), so
/// an ordinary file and an already-merged `.mbn` fall through unchanged.
static std::unique_ptr<MemoryBuffer> mergeSplitMbn(const MemoryBuffer &mdt, StringRef path,
                                                   unsigned &segmentsPlaced) {
  segmentsPlaced = 0;
  StringRef d = mdt.getBuffer();
  if (d.size() < 0x40 || !d.starts_with(StringRef("\x7f" "ELF", 4)) ||
      d[4] != 2 /*ELFCLASS64*/ || d[5] != 1 /*little-endian*/)
    return nullptr;
  // The segment files sit beside the .mdt, named <stem>.b00, <stem>.b01, ...
  // Only treat this as a split set when the first one is present.
  SmallString<256> stem(path);
  llvm::sys::path::replace_extension(stem, "");
  auto segPath = [&](unsigned i) {
    SmallString<256> p(stem);
    p += (i < 10 ? ".b0" : ".b") + std::to_string(i);
    return p;
  };
  if (!llvm::sys::fs::exists(segPath(0)))
    return nullptr;
  auto rd = [&](size_t off, unsigned n) -> uint64_t {
    uint64_t v = 0;
    for (unsigned i = 0; i < n; ++i)
      v |= uint64_t(uint8_t(d[off + i])) << (8 * i);
    return v;
  };
  uint64_t phoff = rd(0x20, 8);
  unsigned phentsize = rd(0x36, 2), phnum = rd(0x38, 2);
  if (phentsize < 56 || phnum == 0 || phnum > 128 ||
      phoff + uint64_t(phnum) * phentsize > d.size())
    return nullptr;
  constexpr uint64_t kCap = uint64_t(512) << 20; // a sane ceiling for one TA
  uint64_t total = d.size();
  for (unsigned i = 0; i < phnum; ++i) {
    uint64_t off = phoff + uint64_t(i) * phentsize;
    uint64_t pOffset = rd(off + 0x08, 8), pFilesz = rd(off + 0x20, 8);
    if (pOffset > kCap || pFilesz > kCap || pOffset + pFilesz > kCap)
      return nullptr;
    total = std::max(total, pOffset + pFilesz);
  }
  auto out = WritableMemoryBuffer::getNewMemBuffer(total, path); // zero-filled
  if (!out)
    return nullptr;
  char *buf = out->getBufferStart();
  memcpy(buf, d.data(), d.size()); // the header, phdrs, and any inline segment
  for (unsigned i = 0; i < phnum; ++i) {
    uint64_t off = phoff + uint64_t(i) * phentsize;
    uint64_t pOffset = rd(off + 0x08, 8), pFilesz = rd(off + 0x20, 8);
    if (!pFilesz)
      continue;
    auto seg = MemoryBuffer::getFile(segPath(i), /*IsText=*/false,
                                     /*RequiresNullTerminator=*/false);
    if (!seg)
      continue; // a segment already inline in the .mdt has no .bNN file
    StringRef s = (*seg)->getBuffer();
    memcpy(buf + pOffset, s.data(), std::min<uint64_t>(pFilesz, s.size()));
    ++segmentsPlaced;
  }
  return segmentsPlaced ? std::move(out) : nullptr;
}

Expected<BinaryImage> BinaryImage::loadFile(StringRef path) {
  auto buf = MemoryBuffer::getFile(path, /*IsText=*/false,
                                   /*RequiresNullTerminator=*/false);
  if (!buf)
    return errorCodeToError(buf.getError());
  std::unique_ptr<MemoryBuffer> data = std::move(*buf);
  // A Windows minidump: a module of it (the main executable unless
  // setPreferredDumpModule says otherwise) at its run-time address, the
  // dump behind it.
  if (MiniDump::isMiniDump(ArrayRef<uint8_t>(
          reinterpret_cast<const uint8_t *>(data->getBufferStart()), data->getBufferSize()))) {
    data.reset();
    auto dump = MiniDump::open(path);
    if (!dump)
      return dump.takeError();
    std::shared_ptr<const MiniDump> d = std::move(*dump);
    auto pe = moduleImageFromDump(*d, preferredDumpModuleName());
    if (!pe)
      return pe.takeError();
    auto img = loadBuffer(MemoryBuffer::getMemBufferCopy(
                              StringRef(reinterpret_cast<const char *>(pe->data()), pe->size()), path),
                          path);
    if (!img)
      return img.takeError();
    // Not a dump file of the image's own: the module's memory layout is
    // how the dump holds it (no "dump in memory layout" note).
    llvm::erase_if(img->notes, [](const std::string &n) { return StringRef(n).starts_with("a dump in memory layout"); });
    const MiniDump::Module *mod = d->moduleFor(img->peBase);
    img->notes.insert(img->notes.begin(),
                      "Windows minidump: module " + (mod ? mod->name().str() : std::string("?")) +
                          " at 0x" + utohexstr(img->peBase) + " (" + std::to_string(d->modules().size()) +
                          " modules, " + std::to_string(d->threads().size()) + " threads)");
    if (Error e = img->attachMemoryDump(std::move(d)))
      return std::move(e);
    return img;
  }
  unsigned mbnSegments = 0;
  if (auto merged = mergeSplitMbn(*data, path, mbnSegments))
    data = std::move(merged);
  auto img = loadBuffer(std::move(data), path);
  if (img && mbnSegments)
    img->notes.insert(img->notes.begin(),
                      "merged Qualcomm split MBN: " + std::to_string(mbnSegments) +
                          " segment file(s) stitched into the .mdt");
  return img;
}

Expected<BinaryImage> BinaryImage::loadCoffArchive(const MemoryBuffer &data,
                                                   StringRef path) {
  auto archOrErr = Archive::create(data.getMemBufferRef());
  if (!archOrErr)
    return archOrErr.takeError();
  Archive &arch = **archOrErr;

  struct ObjMember {
    std::string name;
    std::unique_ptr<COFFObjectFile> coff;
    // 1-based COFF section index -> index into img.segs (-1 if unmapped)
    std::vector<int> secToSeg;
  };

  std::vector<ObjMember> objs;
  std::vector<std::pair<std::string, std::string>> shortImports; // (dll, sym)
  unsigned skippedBitcode = 0, skippedOther = 0;

  Error childErr = Error::success();
  for (const Archive::Child &c : arch.children(childErr)) {
    auto bufOrErr = c.getMemoryBufferRef();
    if (!bufOrErr) {
      consumeError(bufOrErr.takeError());
      ++skippedOther;
      continue;
    }
    MemoryBufferRef mb = *bufOrErr;
    file_magic magic = identify_magic(mb.getBuffer());
    if (magic == file_magic::coff_object) {
      auto coffOrErr = ObjectFile::createCOFFObjectFile(mb);
      if (!coffOrErr) {
        consumeError(coffOrErr.takeError());
        ++skippedOther;
        continue;
      }
      std::string mName;
      if (auto n = c.getName())
        mName = sys::path::filename(*n).str();
      else
        consumeError(n.takeError());
      ObjMember om;
      om.name = std::move(mName);
      om.coff = std::move(*coffOrErr);
      objs.push_back(std::move(om));
    } else if (magic == file_magic::coff_import_library) {
      auto imp = std::make_unique<COFFImportFile>(mb);
      const coff_import_header *hdr = imp->getCOFFImportHeader();
      if (hdr) {
        // String table immediately follows the 20-byte coff_import_header:
        // symbolName\0dllName\0
        StringRef raw = mb.getBuffer();
        if (raw.size() > sizeof(coff_import_header)) {
          StringRef tail = raw.drop_front(sizeof(coff_import_header));
          size_t nul1 = tail.find('\0');
          StringRef sym = nul1 == StringRef::npos ? tail : tail.take_front(nul1);
          StringRef rest = nul1 == StringRef::npos ? "" : tail.drop_front(nul1 + 1);
          size_t nul2 = rest.find('\0');
          StringRef dll = nul2 == StringRef::npos ? rest : rest.take_front(nul2);
          if (!sym.empty())
            shortImports.emplace_back(dll.str(), sym.str());
        }
      }
    } else if (magic == file_magic::coff_cl_gl_object ||
               magic == file_magic::bitcode) {
      ++skippedBitcode;
    } else {
      ++skippedOther;
    }
  }
  if (childErr)
    return std::move(childErr);

  if (objs.empty() && shortImports.empty())
    return createStringError("archive '" + path + "' contains no COFF objects or imports");

  BinaryImage img;
  img.peFormat = true;

  // Determine architecture from the first COFF object (or default to X86_64 for pure import libs).
  if (!objs.empty()) {
    switch (objs[0].coff->getMachine()) {
    case COFF::IMAGE_FILE_MACHINE_AMD64: img.archKind = Arch::X86_64; break;
    case COFF::IMAGE_FILE_MACHINE_I386: img.archKind = Arch::X86_32; break;
    case COFF::IMAGE_FILE_MACHINE_ARM64: img.archKind = Arch::AArch64; break;
    case COFF::IMAGE_FILE_MACHINE_ARMNT:
    case COFF::IMAGE_FILE_MACHINE_ARM: img.archKind = Arch::ARM; break;
    default: img.archKind = Arch::X86_64; break;
    }
  } else {
    img.archKind = Arch::X86_64;
  }

  const bool is64 = (img.archKind == Arch::X86_64 || img.archKind == Arch::AArch64);
  const uint64_t baseAddr = is64 ? 0x140000000ull : 0x10000000ull;
  const uint64_t ptrSize = is64 ? 8 : 4;
  img.peBase = baseAddr;

  // Step 1: Map every non-discardable section of every COFF object to a synthetic VA.
  uint64_t nextVA = baseAddr + 0x1000;
  for (auto &om : objs) {
    uint32_t numSecs = om.coff->getNumberOfSections();
    om.secToSeg.assign(numSecs + 1, -1);
    for (uint32_t sIdx = 1; sIdx <= numSecs; ++sIdx) {
      auto csOrErr = om.coff->getSection(sIdx);
      if (!csOrErr) {
        consumeError(csOrErr.takeError());
        continue;
      }
      const coff_section *cs = *csOrErr;
      if (!cs)
        continue;
      uint32_t ch = cs->Characteristics;
      if (ch & (COFF::IMAGE_SCN_LNK_REMOVE | COFF::IMAGE_SCN_LNK_INFO |
                COFF::IMAGE_SCN_MEM_DISCARDABLE))
        continue;
      StringRef secName;
      if (auto n = om.coff->getSectionName(cs))
        secName = *n;
      else
        consumeError(n.takeError());
      if (secName.starts_with(".debug") || secName == ".drectve" ||
          secName == ".llvm_addrsig" || secName == ".chks64" ||
          secName == ".sxdata" || secName == ".00cfg")
        continue;

      uint32_t sz = std::max<uint32_t>(cs->SizeOfRawData, cs->VirtualSize);
      if (sz == 0)
        continue;

      // Align section VA to 16 bytes (or 64 bytes for code sections).
      uint64_t align = (ch & COFF::IMAGE_SCN_CNT_CODE) ? 64 : 16;
      nextVA = (nextVA + align - 1) & ~(align - 1);

      Segment seg;
      seg.addr = nextVA;
      seg.name = om.name.empty() ? secName.str() : (om.name + ":" + secName.str());
      seg.executable = (ch & (COFF::IMAGE_SCN_MEM_EXECUTE | COFF::IMAGE_SCN_CNT_CODE)) != 0;
      seg.writable = (ch & COFF::IMAGE_SCN_MEM_WRITE) != 0;
      seg.readable = true;

      if (ch & COFF::IMAGE_SCN_CNT_UNINITIALIZED_DATA) {
        seg.bytes.assign(sz, 0);
      } else {
        ArrayRef<uint8_t> rawBytes;
        if (auto ec = om.coff->getSectionContents(cs, rawBytes))
          seg.bytes.assign(sz, 0);
        else {
          seg.bytes.assign(rawBytes.begin(), rawBytes.end());
          if (seg.bytes.size() < sz)
            seg.bytes.resize(sz, 0);
        }
      }

      om.secToSeg[sIdx] = static_cast<int>(img.segs.size());
      img.segs.push_back(std::move(seg));
      nextVA += sz;
    }
    // Page-align between object files so functions from different .objs don't bleed together
    nextVA = (nextVA + 0xfff) & ~uint64_t(0xfff);
  }

  // Step 2: Collect all defined symbols (global & local) and function starts.
  StringMap<uint64_t> globalSyms;
  std::set<uint64_t> seenFuncs;
  for (auto &om : objs) {
    uint32_t nSyms = om.coff->getNumberOfSymbols();
    for (uint32_t i = 0; i < nSyms; ++i) {
      auto symOrErr = om.coff->getSymbol(i);
      if (!symOrErr) {
        consumeError(symOrErr.takeError());
        continue;
      }
      COFFSymbolRef sym = *symOrErr;
      uint32_t numAux = sym.getNumberOfAuxSymbols();
      int32_t secNum = sym.getSectionNumber();
      if (secNum > 0 && static_cast<size_t>(secNum) < om.secToSeg.size()) {
        int segIdx = om.secToSeg[secNum];
        if (segIdx >= 0) {
          const Segment &seg = img.segs[segIdx];
          uint64_t addr = seg.addr + sym.getValue();
          StringRef name;
          if (auto n = om.coff->getSymbolName(sym))
            name = *n;
          else
            consumeError(n.takeError());

          uint8_t sc = sym.getStorageClass();
          bool isExt = (sc == COFF::IMAGE_SYM_CLASS_EXTERNAL);
          bool isStatic = (sc == COFF::IMAGE_SYM_CLASS_STATIC);
          bool isSecSym = (isStatic && sym.getValue() == 0 && numAux > 0);
          if (!name.empty() && !isSecSym) {
            if (isExt || !img.symbols.count(name))
              img.symbols[name] = addr;
            if (isExt && !globalSyms.count(name))
              globalSyms[name] = addr;
            img.byAddr.emplace_back(addr, name.str());

            bool isFunc = (sym.getComplexType() == COFF::IMAGE_SYM_DTYPE_FUNCTION) ||
                          (seg.executable && (isExt || isStatic) &&
                           !name.starts_with("$") && !name.starts_with("."));
            if (isFunc && seg.executable && seenFuncs.insert(addr).second)
              img.funcs.push_back(addr);
          }
        }
      }
      i += numAux;
    }
  }

  // Step 3: Collect all undefined external symbols & short imports into synthetic
  // .idata (IAT slots) and .plt (call thunks) segments so calls resolve cleanly.
  std::vector<std::string> externNames;
  StringMap<uint32_t> externIndex;
  auto internExtern = [&](StringRef rawName) -> uint32_t {
    StringRef base = rawName.starts_with("__imp_") ? rawName.drop_front(6) : rawName;
    auto it = externIndex.find(base);
    if (it != externIndex.end())
      return it->second;
    uint32_t idx = static_cast<uint32_t>(externNames.size());
    externIndex[base] = idx;
    externNames.push_back(base.str());
    return idx;
  };

  for (auto &om : objs) {
    uint32_t nSyms = om.coff->getNumberOfSymbols();
    for (uint32_t i = 0; i < nSyms; ++i) {
      auto symOrErr = om.coff->getSymbol(i);
      if (!symOrErr) {
        consumeError(symOrErr.takeError());
        continue;
      }
      COFFSymbolRef sym = *symOrErr;
      uint32_t numAux = sym.getNumberOfAuxSymbols();
      if (sym.getSectionNumber() == 0 &&
          sym.getStorageClass() == COFF::IMAGE_SYM_CLASS_EXTERNAL) {
        StringRef name;
        if (auto n = om.coff->getSymbolName(sym))
          name = *n;
        else
          consumeError(n.takeError());
        if (!name.empty() && !globalSyms.count(name))
          internExtern(name);
      }
      i += numAux;
    }
  }
  for (const auto &[dll, sym] : shortImports)
    internExtern(sym);

  uint64_t idataAddr = (nextVA + 0xfff) & ~uint64_t(0xfff);
  uint64_t pltAddr = 0;
  constexpr uint64_t kThunkSize = 16;

  if (!externNames.empty()) {
    Segment idata;
    idata.addr = idataAddr;
    idata.name = ".idata";
    idata.readable = true;
    idata.writable = false;
    idata.executable = false;
    idata.bytes.assign(externNames.size() * ptrSize, 0);
    img.segs.push_back(std::move(idata));

    pltAddr = (idataAddr + externNames.size() * ptrSize + 0xfff) & ~uint64_t(0xfff);
    Segment plt;
    plt.addr = pltAddr;
    plt.name = ".plt";
    plt.readable = true;
    plt.writable = false;
    plt.executable = true;
    plt.bytes.assign(externNames.size() * kThunkSize, 0xCC);
    for (size_t i = 0; i < externNames.size(); ++i) {
      uint64_t slot = idataAddr + i * ptrSize;
      uint64_t thunk = pltAddr + i * kThunkSize;
      uint8_t *p = plt.bytes.data() + i * kThunkSize;
      if (img.archKind == Arch::X86_64) {
        // jmp qword ptr [rip + disp32]
        int32_t disp = static_cast<int32_t>(slot - (thunk + 6));
        p[0] = 0xFF;
        p[1] = 0x25;
        support::endian::write32le(p + 2, static_cast<uint32_t>(disp));
      } else if (img.archKind == Arch::X86_32) {
        // jmp dword ptr [abs32]
        p[0] = 0xFF;
        p[1] = 0x25;
        support::endian::write32le(p + 2, static_cast<uint32_t>(slot));
      } else if (img.archKind == Arch::AArch64) {
        // ret (0xD65F03C0)
        support::endian::write32le(p, 0xD65F03C0u);
      }
      img.imports[slot] = externNames[i];
      img.thunks[thunk] = externNames[i];
      img.symbols[externNames[i]] = thunk;
      img.byAddr.emplace_back(slot, "__imp_" + externNames[i]);
      img.byAddr.emplace_back(thunk, externNames[i]);
    }
    img.segs.push_back(std::move(plt));
  }

  for (const auto &[dll, sym] : shortImports) {
    Export ex;
    ex.name = sym;
    ex.forwarder = dll + "!" + sym;
    auto it = externIndex.find(sym);
    if (it != externIndex.end())
      ex.addr = idataAddr + it->second * ptrSize;
    img.exportList.push_back(std::move(ex));
  }

  // Step 4: Apply COFF relocations in every mapped section.
  for (auto &om : objs) {
    uint32_t numSecs = om.coff->getNumberOfSections();
    for (uint32_t sIdx = 1; sIdx <= numSecs; ++sIdx) {
      int segIdx = om.secToSeg[sIdx];
      if (segIdx < 0)
        continue;
      auto csOrErr = om.coff->getSection(sIdx);
      if (!csOrErr || !*csOrErr) {
        if (!csOrErr) consumeError(csOrErr.takeError());
        continue;
      }
      const coff_section *cs = *csOrErr;
      Segment &seg = img.segs[segIdx];

      for (const coff_relocation &rel : om.coff->getRelocations(cs)) {
        uint32_t off = rel.VirtualAddress;
        if (off >= seg.bytes.size())
          continue;
        auto symOrErr = om.coff->getSymbol(rel.SymbolTableIndex);
        if (!symOrErr) {
          consumeError(symOrErr.takeError());
          continue;
        }
        COFFSymbolRef sym = *symOrErr;

        // Resolve target address S
        uint64_t S = 0;
        bool resolved = false;
        int32_t targetSec = sym.getSectionNumber();
        if (targetSec > 0 && static_cast<size_t>(targetSec) < om.secToSeg.size() &&
            om.secToSeg[targetSec] >= 0) {
          S = img.segs[om.secToSeg[targetSec]].addr + sym.getValue();
          resolved = true;
        } else {
          StringRef name;
          if (auto n = om.coff->getSymbolName(sym))
            name = *n;
          else
            consumeError(n.takeError());
          if (!name.empty()) {
            if (auto it = globalSyms.find(name); it != globalSyms.end()) {
              S = it->second;
              resolved = true;
            } else {
              bool isImp = name.starts_with("__imp_");
              StringRef base = isImp ? name.drop_front(6) : name;
              if (auto it = externIndex.find(base); it != externIndex.end()) {
                S = isImp ? (idataAddr + it->second * ptrSize)
                          : (pltAddr + it->second * kThunkSize);
                resolved = true;
              }
            }
          }
        }
        if (!resolved)
          continue;

        uint64_t P = seg.addr + off;
        uint8_t *dst = seg.bytes.data() + off;

        if (img.archKind == Arch::X86_64) {
          switch (rel.Type) {
          case COFF::IMAGE_REL_AMD64_ADDR64:
            if (off + 8 <= seg.bytes.size())
              support::endian::write64le(dst, support::endian::read64le(dst) + S);
            break;
          case COFF::IMAGE_REL_AMD64_ADDR32:
            if (off + 4 <= seg.bytes.size())
              support::endian::write32le(dst, support::endian::read32le(dst) + static_cast<uint32_t>(S));
            break;
          case COFF::IMAGE_REL_AMD64_ADDR32NB:
            if (off + 4 <= seg.bytes.size())
              support::endian::write32le(dst, support::endian::read32le(dst) + static_cast<uint32_t>(S - baseAddr));
            break;
          case COFF::IMAGE_REL_AMD64_REL32:
          case COFF::IMAGE_REL_AMD64_REL32_1:
          case COFF::IMAGE_REL_AMD64_REL32_2:
          case COFF::IMAGE_REL_AMD64_REL32_3:
          case COFF::IMAGE_REL_AMD64_REL32_4:
          case COFF::IMAGE_REL_AMD64_REL32_5: {
            uint64_t extra = rel.Type - COFF::IMAGE_REL_AMD64_REL32;
            if (off + 4 <= seg.bytes.size()) {
              int32_t addend = static_cast<int32_t>(support::endian::read32le(dst));
              int64_t delta = static_cast<int64_t>(S) - static_cast<int64_t>(P + 4 + extra) + addend;
              support::endian::write32le(dst, static_cast<uint32_t>(static_cast<int32_t>(delta)));
            }
            break;
          }
          default:
            break;
          }
        } else if (img.archKind == Arch::X86_32) {
          switch (rel.Type) {
          case COFF::IMAGE_REL_I386_DIR32:
            if (off + 4 <= seg.bytes.size())
              support::endian::write32le(dst, support::endian::read32le(dst) + static_cast<uint32_t>(S));
            break;
          case COFF::IMAGE_REL_I386_DIR32NB:
            if (off + 4 <= seg.bytes.size())
              support::endian::write32le(dst, support::endian::read32le(dst) + static_cast<uint32_t>(S - baseAddr));
            break;
          case COFF::IMAGE_REL_I386_REL32:
            if (off + 4 <= seg.bytes.size()) {
              int32_t addend = static_cast<int32_t>(support::endian::read32le(dst));
              int64_t delta = static_cast<int64_t>(S) - static_cast<int64_t>(P + 4) + addend;
              support::endian::write32le(dst, static_cast<uint32_t>(static_cast<int32_t>(delta)));
            }
            break;
          default:
            break;
          }
        } else if (img.archKind == Arch::AArch64 && off + 4 <= seg.bytes.size()) {
          uint32_t insn = support::endian::read32le(dst);
          switch (rel.Type) {
          case COFF::IMAGE_REL_ARM64_ADDR64:
            if (off + 8 <= seg.bytes.size())
              support::endian::write64le(dst, support::endian::read64le(dst) + S);
            break;
          case COFF::IMAGE_REL_ARM64_BRANCH26: {
            int64_t disp = (static_cast<int64_t>(S) - static_cast<int64_t>(P)) >> 2;
            insn = (insn & 0xFC000000u) | (static_cast<uint32_t>(disp) & 0x03FFFFFFu);
            support::endian::write32le(dst, insn);
            break;
          }
          case COFF::IMAGE_REL_ARM64_PAGEBASE_REL21: {
            int64_t pageDelta = static_cast<int64_t>(S & ~0xFFFull) - static_cast<int64_t>(P & ~0xFFFull);
            uint32_t imm = static_cast<uint32_t>(pageDelta >> 12);
            insn = (insn & 0x9F00001Fu) | ((imm & 3u) << 29) | (((imm >> 2) & 0x7FFFFu) << 5);
            support::endian::write32le(dst, insn);
            break;
          }
          case COFF::IMAGE_REL_ARM64_PAGEOFFSET_12A: {
            uint32_t imm12 = static_cast<uint32_t>(S & 0xFFFu);
            insn = (insn & 0xFFC003FFu) | (imm12 << 10);
            support::endian::write32le(dst, insn);
            break;
          }
          case COFF::IMAGE_REL_ARM64_PAGEOFFSET_12L: {
            uint32_t shift = (insn >> 30) & 3u;
            uint32_t imm12 = static_cast<uint32_t>((S & 0xFFFu) >> shift);
            insn = (insn & 0xFFC003FFu) | (imm12 << 10);
            support::endian::write32le(dst, insn);
            break;
          }
          default:
            break;
          }
        }
      }
    }
  }

  std::sort(img.funcs.begin(), img.funcs.end());
  img.funcs.erase(std::unique(img.funcs.begin(), img.funcs.end()), img.funcs.end());
  std::sort(img.byAddr.begin(), img.byAddr.end(),
            [](const auto &a, const auto &b) { return a.first < b.first; });
  if (!img.funcs.empty())
    img.entry = img.funcs.front();

  std::string note = "Windows COFF archive (.lib): " + std::to_string(objs.size()) +
                     " object(s), " + std::to_string(img.funcs.size()) + " function(s)";
  if (!shortImports.empty())
    note += ", " + std::to_string(shortImports.size()) + " import(s)";
  if (skippedBitcode > 0)
    note += " (skipped " + std::to_string(skippedBitcode) + " LTCG/bitcode member(s))";
  img.notes.push_back(std::move(note));

  return img;
}

Expected<BinaryImage> BinaryImage::loadBuffer(std::unique_ptr<MemoryBuffer> data, StringRef path) {
  if (identify_magic(data->getBuffer()) == file_magic::archive)
    return loadCoffArchive(*data, path);
  // A universal (fat) Mach-O file: one slice, the preferred one (see
  // setPreferredSlice), said in a load note.
  std::string sliceNote;
  if (identify_magic(data->getBuffer()) == file_magic::macho_universal_binary) {
    auto fat = MachOUniversalBinary::create(data->getMemBufferRef());
    if (!fat)
      return fat.takeError();
    std::vector<std::string> archs;
    for (const auto &o : (*fat)->objects())
      archs.push_back(o.getArchFlagName());
    std::string pick;
    std::vector<std::string> order;
    if (!preferredSliceName().empty())
      order.push_back(preferredSliceName());
    for (const char *a : {"arm64", "arm64e", "x86_64"})
      order.push_back(a);
    for (const std::string &want : order)
      if (llvm::is_contained(archs, want)) {
        pick = want;
        break;
      }
    if (pick.empty() && !archs.empty())
      pick = archs.front();
    if (!preferredSliceName().empty() && pick != preferredSliceName())
      return createStringError("no slice '" + preferredSliceName() +
                               "' in this fat file (it has " +
                               llvm::join(archs, ", ") + ")");
    auto slice = (*fat)->getMachOObjectForArch(pick);
    if (!slice)
      return slice.takeError();
    // Copy the slice: the image outlives the fat buffer's view.
    MemoryBufferRef ref = (*slice)->getMemoryBufferRef();
    data = MemoryBuffer::getMemBufferCopy(ref.getBuffer(), path);
    sliceNote = "fat Mach-O with slices " + llvm::join(archs, ", ") +
                "; using " + pick + " (--slice=ARCH picks another)";
  }
  auto parsed = ObjectFile::createObjectFile(data->getMemBufferRef());
  if (!parsed) {
    // Some PE files carry data directories that point outside the image
    // (protectors do this on purpose), which LLVM rejects. Retry with those
    // directories cleared; the loader does not use them.
    std::unique_ptr<MemoryBuffer> fixed = sanitizePE(*data);
    if (!fixed)
      return parsed.takeError();
    consumeError(parsed.takeError());
    data = std::move(fixed);
    parsed = ObjectFile::createObjectFile(data->getMemBufferRef());
    if (!parsed)
      return parsed.takeError();
  }
  std::unique_ptr<ObjectFile> owning = std::move(*parsed);
  ObjectFile *obj = owning.get();

  BinaryImage img;
  switch (obj->getArch()) {
  case Triple::x86_64: img.archKind = Arch::X86_64; break;
  case Triple::aarch64: img.archKind = Arch::AArch64; break;
  case Triple::x86: img.archKind = Arch::X86_32; break;
  case Triple::arm:
  case Triple::thumb: img.archKind = Arch::ARM; break;
  case Triple::bpfel: img.archKind = Arch::BPF; img.bpfBigEndian = false; break;
  case Triple::bpfeb: img.archKind = Arch::BPF; img.bpfBigEndian = true; break;
  case Triple::riscv64: img.archKind = Arch::RISCV64; break;
  case Triple::riscv32: img.archKind = Arch::RISCV32; break;
  default: img.archKind = Arch::Unknown; break;
  }
  img.peFormat = isa<COFFObjectFile>(obj);
  img.machoFormat = isa<MachOObjectFile>(obj);
  if (!sliceNote.empty())
    img.notes.push_back(sliceNote);
  if (img.archKind == Arch::ARM)
    if (auto *elf = dyn_cast<ELFObjectFileBase>(obj))
      img.hardFloat = elf->getPlatformFlags() & ELF::EF_ARM_ABI_FLOAT_HARD;
  // RISC-V: the float ABI in e_flags (0 soft, 2 single, 4 double); bare
  // bytes count as LP64D (ILP32D).
  if (img.archKind == Arch::RISCV64 || img.archKind == Arch::RISCV32) {
    img.hardFloat = true;
    if (auto *elf = dyn_cast<ELFObjectFileBase>(obj))
      img.hardFloat =
          (elf->getPlatformFlags() & ELF::EF_RISCV_FLOAT_ABI) != 0;
  }

  // eBPF object files are usually relocatable ELFs (ET_REL) whose sections all
  // have sh_addr == 0. Assign non-overlapping page-aligned synthetic virtual
  // addresses so disassembly, xrefs, lifting, and data folding work uniformly.
  bool bpfReloc = false;
  std::map<uint64_t, uint64_t> bpfSecBase;
  uint64_t bpfNextVA = 0x10000;
  if (img.archKind == Arch::BPF && obj->isRelocatableObject())
    bpfReloc = true;
  // AArch64 kernel modules (.ko) are relocatable ELFs (ET_REL) too: lay their
  // sh_addr==0 sections out at synthetic VAs just like eBPF, then apply the
  // static relocations below so bl/adrp targets and data pointers resolve.
  bool a64Reloc = img.archKind == Arch::AArch64 && obj->isRelocatableObject();
  bool synthReloc = bpfReloc || a64Reloc;

  // Sections give precise contents and are present in all three formats.
  // Only allocated sections with an address are mapped (plus synthetic VAs for
  // relocatable eBPF sections).
  for (const SectionRef &sec : obj->sections()) {
    std::string secName;
    if (auto name = sec.getName())
      secName = name->str();
    else
      consumeError(name.takeError());
    if (img.archKind == Arch::BPF &&
        (secName == ".BTF" || secName == ".BTF.ext")) {
      if (auto contents = sec.getContents()) {
        auto &dst = secName == ".BTF" ? img.btfBytes : img.btfExtBytes;
        dst.assign(contents->bytes_begin(), contents->bytes_end());
      } else {
        consumeError(contents.takeError());
      }
    }
    uint64_t mappedSize = sec.getSize();
    if (auto *coff = dyn_cast<COFFObjectFile>(obj))
      if (const coff_section *cs = coff->getCOFFSection(sec))
        mappedSize = std::max<uint64_t>(mappedSize, cs->VirtualSize);
    if (mappedSize == 0)
      continue;
    if (auto *elf = dyn_cast<ELFObjectFileBase>(obj)) {
      (void)elf;
      if (!(ELFSectionRef(sec).getFlags() & ELF::SHF_ALLOC))
        continue;
    }
    if (sec.getAddress() == 0 && !synthReloc) {
      // A relocatable object's sections are unplaced (sh_addr 0); eBPF and
      // AArch64 .ko get synthetic VAs below. But a non-relocatable ELF
      // (ET_EXEC/ET_DYN) can
      // legitimately link allocated content at virtual address 0 -- PIE
      // binaries and firmware/trustlets (a QSEE keymaster trustlet puts its
      // whole code segment at VA 0). Keep it, so the code is mapped,
      // disassembled and discovered rather than silently dropped. PE/Mach-O
      // at 0 stays filtered (there 0 is not meaningful content).
      if (!isa<ELFObjectFileBase>(obj) || obj->isRelocatableObject())
        continue;
    }
    Segment seg;
    addSection(seg, sec);
    if (synthReloc && sec.getAddress() == 0) {
      seg.addr = bpfNextVA;
      bpfSecBase[sec.getIndex()] = seg.addr;
      bpfNextVA = (bpfNextVA + mappedSize + 0xfff) & ~uint64_t(0xfff);
      if (seg.bytes.size() < mappedSize)
        seg.bytes.resize(mappedSize, 0);
    }
    seg.name = secName;
    if (isa<ELFObjectFileBase>(obj)) {
      uint64_t flags = ELFSectionRef(sec).getFlags();
      if (ELFSectionRef(sec).getType() != ELF::SHT_NOBITS) {
        seg.fileOffset = ELFSectionRef(sec).getOffset();
        seg.fileSize = sec.getSize();
      }
      seg.executable = flags & ELF::SHF_EXECINSTR;
      seg.writable = flags & ELF::SHF_WRITE;
      // RELRO sections (filled once at load, then protected); not
      // .got.plt (lazy binding writes it).
      if (seg.name == ".got" || seg.name == ".data.rel.ro")
        img.relro.push_back({seg.addr, seg.addr + seg.bytes.size()});
    }
    if (auto *coff = dyn_cast<COFFObjectFile>(obj)) {
      // PE: map the whole virtual size (zero-filled past the raw data) and
      // take permissions from the memory flags; packers and protectors put
      // code in sections without IMAGE_SCN_CNT_CODE.
      const coff_section *cs = coff->getCOFFSection(sec);
      uint32_t ch = cs->Characteristics;
      seg.executable = ch & COFF::IMAGE_SCN_MEM_EXECUTE;
      seg.writable = ch & COFF::IMAGE_SCN_MEM_WRITE;
      seg.readable = ch & COFF::IMAGE_SCN_MEM_READ;
      seg.fileOffset = cs->PointerToRawData;
      seg.fileSize = cs->SizeOfRawData;
      if (cs->VirtualSize > seg.bytes.size())
        seg.bytes.resize(cs->VirtualSize, 0);
    }
    if (auto *mo = dyn_cast<MachOObjectFile>(obj)) {
      // Mach-O: LLVM marks __TEXT,__const as isData(), so take writability
      // from the enclosing segment's initprot (VM_PROT_WRITE = 2).
      seg.writable = false;
      for (const auto &lc : mo->load_commands()) {
        uint64_t vm = 0, vmsz = 0;
        uint32_t initprot = 0;
        if (lc.C.cmd == MachO::LC_SEGMENT_64) {
          auto sc = mo->getSegment64LoadCommand(lc);
          vm = sc.vmaddr; vmsz = sc.vmsize; initprot = sc.initprot;
        } else if (lc.C.cmd == MachO::LC_SEGMENT) {
          auto sc = mo->getSegmentLoadCommand(lc);
          vm = sc.vmaddr; vmsz = sc.vmsize; initprot = sc.initprot;
        } else {
          continue;
        }
        if (seg.addr >= vm && seg.addr < vm + vmsz) {
          seg.writable = (initprot & 2 /* VM_PROT_WRITE */) != 0;
          break;
        }
      }
    }
    img.segs.push_back(std::move(seg));
  }
  // An ELF file without section headers: by its program headers.
  std::vector<LoadedRange> ranges;
  if (img.segs.empty() && !obj->isRelocatableObject()) {
    auto map = [&](const auto &elf) {
      ranges = mapProgramHeaders(elf.getELFFile(), img.archKind, img.segs,
                                 img.imports, img.notes);
    };
    if (auto *elf = dyn_cast<ELF64LEObjectFile>(obj))
      map(*elf);
    else if (auto *elf = dyn_cast<ELF32LEObjectFile>(obj))
      map(*elf);
    else if (auto *elf = dyn_cast<ELF64BEObjectFile>(obj))
      map(*elf);
    else if (auto *elf = dyn_cast<ELF32BEObjectFile>(obj))
      map(*elf);
  }
  std::sort(img.segs.begin(), img.segs.end(),
            [](const Segment &a, const Segment &b) { return a.addr < b.addr; });

  auto symVA = [&](const SymbolRef &sym) -> std::optional<uint64_t> {
    auto fl = sym.getFlags();
    if (!fl) {
      consumeError(fl.takeError());
      return std::nullopt;
    }
    if (*fl & SymbolRef::SF_Undefined)
      return std::nullopt;
    auto rawAddr = sym.getAddress();
    if (!rawAddr) {
      consumeError(rawAddr.takeError());
      return std::nullopt;
    }
    if (!synthReloc)
      return *rawAddr ? std::optional<uint64_t>(*rawAddr) : std::nullopt;
    auto sec = sym.getSection();
    if (!sec) {
      consumeError(sec.takeError());
      return std::nullopt;
    }
    if (*sec == obj->section_end())
      return std::nullopt;
    auto it = bpfSecBase.find((*sec)->getIndex());
    if (it == bpfSecBase.end())
      return std::nullopt;
    return it->second + *rawAddr;
  };

  auto addSymbol = [&](const SymbolRef &sym) {
    auto name = sym.getName();
    auto type = sym.getType();
    if (!name || !type || name->empty()) {
      consumeError(name.takeError());
      consumeError(type.takeError());
      return;
    }
    if (bpfReloc && isa<ELFObjectFileBase>(obj)) {
      uint8_t elfTy = ELFSymbolRef(sym).getELFType();
      if (elfTy == ELF::STT_SECTION || elfTy == ELF::STT_FILE)
        return;
    }
    auto addr = symVA(sym);
    if (!addr || *addr == 0)
      return;
    // Arm mapping symbols ($x code, $d data, $a/$t AArch32), maybe with a
    // ".N" suffix: they mark code/data boundaries, they are not names.
    {
      StringRef n = *name;
      // RISC-V code mapping symbols may carry the ISA string ($xrv64i2p1...).
      bool rvIsa = (img.archKind == Arch::RISCV64 ||
                    img.archKind == Arch::RISCV32) &&
                   n.starts_with("$x");
      if (rvIsa || (n.size() >= 2 && n[0] == '$' &&
                    StringRef("xdat").contains(n[1]) &&
                    (n.size() == 2 || n[2] == '.'))) {
        if (img.archKind == Arch::ARM)
          img.mapping[*addr] = n[1];
        return;
      }
    }
    // Mach-O: C names carry a leading underscore (_main, __Z3foov); the
    // image uses the C-level name (main, _Z3foov), like ELF.
    StringRef cname = *name;
    if (img.machoFormat && cname.size() > 1 && cname[0] == '_')
      cname = cname.drop_front();
    if (img.symbols.try_emplace(cname, *addr).second)
      img.byAddr.push_back({*addr, cname.str()});
    if (*type == SymbolRef::ST_Function) {
      img.funcs.push_back(*addr);
      // ARM: Thumb functions (LLVM clears bit 0 of the address and reports
      // it as a flag).
      if (img.archKind == Arch::ARM) {
        auto fl = sym.getFlags();
        if (fl && (*fl & SymbolRef::SF_Thumb))
          img.thumbStarts.insert(*addr);
        else if (!fl)
          consumeError(fl.takeError());
      }
    }
  };
  for (const SymbolRef &sym : obj->symbols())
    addSymbol(sym);
  if (auto *elf = dyn_cast<ELFObjectFileBase>(obj))
    for (const SymbolRef &sym : elf->getDynamicSymbolIterators()) {
      addSymbol(sym);
      // Defined global dynamic symbols are the exports.
      Expected<uint32_t> flags = sym.getFlags();
      auto name = sym.getName();
      auto addr = sym.getAddress();
      if (flags && name && addr && *addr && !name->empty() &&
          !(*flags & SymbolRef::SF_Undefined) &&
          (*flags & SymbolRef::SF_Global))
        img.exportList.push_back({name->str(), *addr, 0, ""});
      else {
        if (!flags)
          consumeError(flags.takeError());
        if (!name)
          consumeError(name.takeError());
        if (!addr)
          consumeError(addr.takeError());
      }
    }
  if (auto *coff = dyn_cast<COFFObjectFile>(obj)) {
    // A dump in memory layout (see isMemoryLayoutDump).
    {
      uint64_t sizeOfImage = 0;
      if (const pe32plus_header *h = coff->getPE32PlusHeader())
        sizeOfImage = h->SizeOfImage;
      else if (const pe32_header *h = coff->getPE32Header())
        sizeOfImage = h->SizeOfImage;
      unsigned n = 0;
      bool all = true;
      for (const SectionRef &sec : coff->sections()) {
        const coff_section *cs = coff->getCOFFSection(sec);
        if (!cs || !cs->VirtualSize)
          continue;
        ++n;
        all &= cs->PointerToRawData == cs->VirtualAddress &&
               cs->SizeOfRawData >= cs->VirtualSize;
      }
      img.memoryLayoutDump = n && all && sizeOfImage &&
                             coff->getData().size() >= sizeOfImage;
      if (img.memoryLayoutDump)
        img.notes.push_back("a dump in memory layout (sections at their "
                            "virtual addresses): lifted as a memory snapshot "
                            "(writable data folded), see Deobfuscation");
    }
    addPEFunctions(img, *coff);
    // Import address table slots. Read by hand, every access checked:
    // LLVM's lookup_table_symbols() aborts (cantFail) on an entry that is
    // no RVA, and memory dumps hold junk or resolved addresses there.
    bool pe64 = coff->getBytesInAddress() == 8;
    unsigned width = coff->getBytesInAddress();
    auto entryAt = [&](uint32_t rva, uint64_t &v) {
      ArrayRef<uint8_t> b;
      if (!rva || errorToBool(coff->getRvaAndSizeAsBytes(rva, width, b)) ||
          b.size() < width)
        return false;
      v = 0;
      for (unsigned i = 0; i < width; ++i)
        v |= uint64_t(b[i]) << (8 * i);
      return true;
    };
    // A NUL-terminated string at `rva`, within the file's bytes (LLVM's
    // getName/getHintName read past the end of a truncated table).
    auto cStringAt = [&](uint32_t rva, StringRef &out) {
      uintptr_t p = 0;
      if (!rva || errorToBool(coff->getRvaPtr(rva, p)))
        return false;
      StringRef data = coff->getData();
      const char *b = data.data(), *e = b + data.size(), *q = reinterpret_cast<const char *>(p);
      if (q < b || q >= e)
        return false;
      const void *z = memchr(q, 0, std::min<size_t>(size_t(e - q), 512));
      if (!z)
        return false;
      out = StringRef(q, static_cast<const char *>(z) - q);
      return true;
    };
    auto printable = [](StringRef t) {
      return !t.empty() && t.size() < 512 &&
             llvm::all_of(t, [](char c) { return c > 0x20 && c < 0x7f; });
    };
    // An entry's name ("" unknown), or nullopt when it is no import entry.
    auto entryName = [&](uint64_t v) -> std::optional<std::string> {
      uint64_t ordFlag = pe64 ? (1ull << 63) : (1ull << 31);
      if (v & ordFlag) // the ordinal in the low 16 bits, the rest zero
        return (v & ~ordFlag) >> 16 ? std::nullopt
                                    : std::optional<std::string>("#" + std::to_string(uint16_t(v)));
      if (v >> 31)
        return std::nullopt;
      StringRef name;
      if (!cStringAt(uint32_t(v) + 2, name) || !printable(name))
        return std::nullopt;
      return name.str();
    };
    for (const ImportDirectoryEntryRef &dir : coff->import_directories()) {
      StringRef dll;
      uint32_t iat = 0, ilt = 0;
      const coff_import_directory_table_entry *ent = nullptr;
      if (errorToBool(dir.getImportTableEntry(ent)) || !ent ||
          !cStringAt(ent->NameRVA, dll) || !printable(dll) ||
          errorToBool(dir.getImportAddressTableRVA(iat)) ||
          errorToBool(dir.getImportLookupTableRVA(ilt))) {
        continue;
      }
      uint64_t probe;
      if (!entryAt(iat, probe))
        continue; // the slots are not in the image
      // Names from the import lookup table: the IAT holds the same name
      // references only until the loader binds it (bound imports, memory
      // dumps, zero-filled IATs); without a lookup table, from the IAT.
      bool haveIlt = entryAt(ilt, probe);
      for (uint32_t k = 0; k < 0x10000; ++k) {
        uint64_t lv = 0, av = 0;
        bool l = haveIlt && entryAt(ilt + k * width, lv);
        bool a = entryAt(iat + k * width, av);
        if (!a || (haveIlt ? (!l || lv == 0) : av == 0))
          break;
        std::optional<std::string> entry = haveIlt ? entryName(lv) : entryName(av);
        if (!entry && haveIlt)
          entry = entryName(av);
        if (!entry)
          break; // not an import table (junk)
        std::string n = (dll + "!" + *entry).str();
        uint64_t slot = coff->getImageBase() + iat + uint64_t(k) * width;
        // i386 stdcall decorations (Sleep@4) are not part of the API name.
        if (img.archKind == Arch::X86_32) {
          StringRef nm = n;
          size_t at = nm.rfind('@');
          unsigned bytes;
          if (at != StringRef::npos && at > nm.find('!') + 1 &&
              !nm.drop_front(at + 1).getAsInteger(10, bytes))
            n = nm.take_front(at).str();
        }
        StringRef fn = StringRef(n).rsplit('!').second;
        if (fn == "VirtualProtect" || fn == "VirtualProtectEx" ||
            fn == "NtProtectVirtualMemory" || fn == "ZwProtectVirtualMemory")
          img.mayProtect = true;
        img.imports[slot] = n;
      }
    }
  }
  if (isa<ELFObjectFileBase>(obj)) {
    if (img.archKind == Arch::BPF && bpfReloc) {
      auto readU32 = [&](const uint8_t *p) -> uint32_t {
        if (img.bpfBigEndian)
          return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
                 (uint32_t(p[2]) << 8) | uint32_t(p[3]);
        return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
               (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
      };
      auto writeU32 = [&](uint8_t *p, uint32_t v) {
        if (img.bpfBigEndian) {
          p[0] = uint8_t(v >> 24);
          p[1] = uint8_t(v >> 16);
          p[2] = uint8_t(v >> 8);
          p[3] = uint8_t(v);
        } else {
          p[0] = uint8_t(v);
          p[1] = uint8_t(v >> 8);
          p[2] = uint8_t(v >> 16);
          p[3] = uint8_t(v >> 24);
        }
      };
      // Apply BPF relocations into the synthetically laid-out sections.
      for (const SectionRef &sec : obj->sections()) {
        auto targetSec = sec.getRelocatedSection();
        if (!targetSec) {
          consumeError(targetSec.takeError());
          continue;
        }
        if (*targetSec == obj->section_end())
          continue;
        auto baseIt = bpfSecBase.find((*targetSec)->getIndex());
        if (baseIt == bpfSecBase.end())
          continue;
        uint64_t secVA = baseIt->second;
        for (const RelocationRef &r : sec.relocations()) {
          uint64_t type = r.getType();
          uint64_t siteVA = secVA + r.getOffset();
          auto sym = r.getSymbol();
          if (sym == obj->symbol_end())
            continue;
          auto targetVA = symVA(*sym);
          if (!targetVA) {
            if (auto nm = sym->getName(); nm && !nm->empty())
              img.bpfExterns[siteVA] = nm->str();
            else if (!nm)
              consumeError(nm.takeError());
            continue;
          }
          ArrayRef<uint8_t> old = img.bytesAt(siteVA);
          if (type == ELF::R_BPF_64_64 && old.size() >= 16) {
            uint64_t addend = uint64_t(readU32(old.data() + 4)) |
                              (uint64_t(readU32(old.data() + 12)) << 32);
            uint64_t val = *targetVA + addend;
            uint8_t buf[16];
            std::memcpy(buf, old.data(), 16);
            writeU32(buf + 4, uint32_t(val));
            writeU32(buf + 12, uint32_t(val >> 32));
            img.writeBytes(siteVA, buf);
          } else if (type == ELF::R_BPF_64_32 && old.size() >= 8) {
            // Subprogram PC-relative call: origImm encodes (offset/8 - 1)
            // within the target section (or -1 for a direct FUNC symbol).
            uint8_t op = old[0];
            uint8_t regs = old[1];
            uint8_t srcReg = img.bpfBigEndian ? (regs & 0xf) : ((regs >> 4) & 0xf);
            if (op == 0x85 && srcReg == 1) {
              int32_t origImm = int32_t(readU32(old.data() + 4));
              uint64_t dstVA = uint64_t(int64_t(*targetVA) +
                                        int64_t(origImm + 1) * 8);
              int32_t rel = int32_t((int64_t(dstVA) - int64_t(siteVA + 8)) / 8);
              uint8_t buf[8];
              std::memcpy(buf, old.data(), 8);
              writeU32(buf + 4, uint32_t(rel));
              img.writeBytes(siteVA, buf);
            }
          } else if (type == ELF::R_BPF_64_ABS64 && old.size() >= 8) {
            uint64_t addend = uint64_t(readU32(old.data())) |
                              (uint64_t(readU32(old.data() + 4)) << 32);
            uint64_t val = *targetVA + addend;
            uint8_t buf[8];
            writeU32(buf, uint32_t(val));
            writeU32(buf + 4, uint32_t(val >> 32));
            img.writeBytes(siteVA, buf);
          } else if (type == ELF::R_BPF_64_ABS32 && old.size() >= 4) {
            uint32_t val = uint32_t(*targetVA) + readU32(old.data());
            uint8_t buf[4];
            writeU32(buf, val);
            img.writeBytes(siteVA, buf);
          }
        }
      }
      // Ensure every executable BPF section has at least one function entry.
      for (const Segment &seg : img.segs) {
        if (!seg.executable || seg.bytes.empty())
          continue;
        bool hasInSeg = false;
        for (uint64_t f : img.funcs)
          if (f >= seg.addr && f < seg.addr + seg.bytes.size()) {
            hasInSeg = true;
            break;
          }
        if (!hasInSeg) {
          img.funcs.push_back(seg.addr);
          if (!seg.name.empty() && img.symbols.try_emplace(seg.name, seg.addr).second)
            img.byAddr.push_back({seg.addr, seg.name});
        }
      }
    }
    if (a64Reloc) {
      // Undefined externs a branch targets (e.g. __kmalloc) get a one-
      // instruction `ret` stub at a synthetic VA and a name, so the call reads
      // as the symbol instead of an unresolved self-reference.
      std::map<std::string, uint64_t> stub;
      auto externStub = [&](llvm::StringRef name) -> uint64_t {
        auto it = stub.find(name.str());
        if (it != stub.end())
          return it->second;
        uint64_t va = bpfNextVA;
        bpfNextVA += 4;
        stub.emplace(name.str(), va);
        return va;
      };
      auto relocTarget = [&](const SymbolRef &s) -> std::optional<uint64_t> {
        if (auto va = symVA(s))
          return va;
        auto nm = s.getName();
        if (!nm || nm->empty()) {
          if (!nm)
            consumeError(nm.takeError());
          return std::nullopt;
        }
        return externStub(*nm);
      };
      // Pass 1: reserve a stub for every branch to an undefined extern.
      for (const SectionRef &sec : obj->sections()) {
        auto tgt = sec.getRelocatedSection();
        if (!tgt) {
          consumeError(tgt.takeError());
          continue;
        }
        if (*tgt == obj->section_end() ||
            bpfSecBase.find((*tgt)->getIndex()) == bpfSecBase.end())
          continue;
        for (const RelocationRef &r : sec.relocations()) {
          uint64_t type = r.getType();
          if (type != ELF::R_AARCH64_CALL26 && type != ELF::R_AARCH64_JUMP26)
            continue;
          auto sym = r.getSymbol();
          if (sym == obj->symbol_end() || symVA(*sym))
            continue;
          if (auto nm = sym->getName(); nm && !nm->empty())
            externStub(*nm);
          else if (!nm)
            consumeError(nm.takeError());
        }
      }
      if (!stub.empty()) {
        uint64_t base = UINT64_MAX, top = 0;
        for (auto &kv : stub) {
          base = std::min(base, kv.second);
          top = std::max(top, kv.second + 4);
        }
        Segment plt;
        plt.addr = base;
        plt.name = ".plt.synth";
        plt.readable = true;
        plt.executable = true;
        plt.writable = false;
        plt.bytes.assign(top - base, 0);
        for (auto &kv : stub) {
          support::endian::write32le(plt.bytes.data() + (kv.second - base),
                                     0xD65F03C0u); // ret
          img.symbols.try_emplace(kv.first, kv.second);
          img.byAddr.push_back({kv.second, kv.first});
          img.funcs.push_back(kv.second);
          img.thunks[kv.second] = kv.first;
        }
        img.segs.push_back(std::move(plt));
        std::sort(img.segs.begin(), img.segs.end(),
                  [](const Segment &a, const Segment &b) { return a.addr < b.addr; });
        bpfNextVA = (bpfNextVA + 0xfff) & ~uint64_t(0xfff);
      }
      // Pass 2: apply the static RELA relocations into the mapped sections.
      for (const SectionRef &sec : obj->sections()) {
        auto tgt = sec.getRelocatedSection();
        if (!tgt) {
          consumeError(tgt.takeError());
          continue;
        }
        if (*tgt == obj->section_end())
          continue;
        auto baseIt = bpfSecBase.find((*tgt)->getIndex());
        if (baseIt == bpfSecBase.end())
          continue;
        uint64_t secVA = baseIt->second;
        for (const RelocationRef &r : sec.relocations()) {
          uint64_t type = r.getType();
          uint64_t P = secVA + r.getOffset();
          auto sym = r.getSymbol();
          if (sym == obj->symbol_end())
            continue;
          auto tv = relocTarget(*sym);
          if (!tv)
            continue;
          uint64_t S = *tv;
          int64_t A = 0;
          if (auto ad = ELFRelocationRef(r).getAddend())
            A = *ad;
          else
            consumeError(ad.takeError());
          ArrayRef<uint8_t> old = img.bytesAt(P);
          if (old.size() < 4)
            continue;
          uint32_t insn = support::endian::read32le(old.data());
          auto patch32 = [&](uint32_t v) {
            uint8_t b[4];
            support::endian::write32le(b, v);
            img.writeBytes(P, b);
          };
          switch (type) {
          case ELF::R_AARCH64_CALL26:
          case ELF::R_AARCH64_JUMP26: {
            int64_t off = int64_t(S + A) - int64_t(P);
            patch32((insn & 0xfc000000u) | (uint32_t(off >> 2) & 0x03ffffffu));
            break;
          }
          case ELF::R_AARCH64_ADR_PREL_PG_HI21: {
            int64_t x = int64_t((S + A) & ~uint64_t(0xfff)) -
                        int64_t(P & ~uint64_t(0xfff));
            uint32_t imm = uint32_t(x >> 12);
            patch32((insn & 0x9f00001fu) | ((imm & 0x3u) << 29) |
                    (((imm >> 2) & 0x7ffffu) << 5));
            break;
          }
          case ELF::R_AARCH64_ADD_ABS_LO12_NC:
            patch32((insn & 0xffc003ffu) | ((uint32_t(S + A) & 0xfffu) << 10));
            break;
          case ELF::R_AARCH64_LDST8_ABS_LO12_NC:
          case ELF::R_AARCH64_LDST16_ABS_LO12_NC:
          case ELF::R_AARCH64_LDST32_ABS_LO12_NC:
          case ELF::R_AARCH64_LDST64_ABS_LO12_NC:
          case ELF::R_AARCH64_LDST128_ABS_LO12_NC: {
            unsigned scale = type == ELF::R_AARCH64_LDST8_ABS_LO12_NC    ? 0
                             : type == ELF::R_AARCH64_LDST16_ABS_LO12_NC ? 1
                             : type == ELF::R_AARCH64_LDST32_ABS_LO12_NC ? 2
                             : type == ELF::R_AARCH64_LDST64_ABS_LO12_NC ? 3
                                                                         : 4;
            uint32_t imm = (uint32_t(S + A) & 0xfffu) >> scale;
            patch32((insn & 0xffc003ffu) | (imm << 10));
            break;
          }
          case ELF::R_AARCH64_ABS64:
          case ELF::R_AARCH64_PREL64: {
            uint64_t v = type == ELF::R_AARCH64_PREL64
                             ? uint64_t(int64_t(S + A) - int64_t(P))
                             : S + A;
            uint8_t b[8];
            for (unsigned k = 0; k < 8; ++k)
              b[k] = uint8_t(v >> (8 * k));
            img.writeBytes(P, b);
            break;
          }
          case ELF::R_AARCH64_ABS32:
          case ELF::R_AARCH64_PREL32:
            patch32(type == ELF::R_AARCH64_PREL32
                        ? uint32_t(int64_t(S + A) - int64_t(P))
                        : uint32_t(S + A));
            break;
          default:
            break;
          }
        }
      }
      // Every executable section should have a function entry to anchor it.
      for (const Segment &seg : img.segs) {
        if (!seg.executable || seg.bytes.empty())
          continue;
        bool has = false;
        for (uint64_t f : img.funcs)
          if (f >= seg.addr && f < seg.addr + seg.bytes.size()) {
            has = true;
            break;
          }
        if (!has) {
          img.funcs.push_back(seg.addr);
          if (!seg.name.empty() &&
              img.symbols.try_emplace(seg.name, seg.addr).second)
            img.byAddr.push_back({seg.addr, seg.name});
        }
      }
    }
    // GOT slots written by the dynamic linker (JUMP_SLOT, GLOB_DAT). Skipped
    // for relocatable objects laid out synthetically (eBPF, AArch64 .ko): their
    // relocation offsets are section-relative and are applied in the dedicated
    // passes above, not as dynamic-linker GOT writes at those offsets.
    for (const SectionRef &sec : obj->sections())
      for (const RelocationRef &r : sec.relocations()) {
        if (synthReloc)
          continue;
        uint64_t type = r.getType();
        if (img.archKind == Arch::X86_32 || img.archKind == Arch::ARM) {
          // REL (i386 and ARM): the addend is in the slot. RELATIVE slots
          // already hold their value at base 0; absolute 32-bit
          // relocations against a defined symbol add its address.
          bool arm = img.archKind == Arch::ARM;
          uint64_t kAbs32 = arm ? ELF::R_ARM_ABS32 : ELF::R_386_32,
                   kSlot = arm ? ELF::R_ARM_JUMP_SLOT : ELF::R_386_JUMP_SLOT,
                   kGlob = arm ? ELF::R_ARM_GLOB_DAT : ELF::R_386_GLOB_DAT;
          if (type == kAbs32) {
            auto sym = r.getSymbol();
            if (sym == obj->symbol_end())
              continue;
            Expected<uint64_t> sv = sym->getAddress();
            Expected<uint32_t> fl = sym->getFlags();
            if (!sv || !fl || (*fl & SymbolRef::SF_Undefined) || !*sv) {
              if (!sv)
                consumeError(sv.takeError());
              if (!fl)
                consumeError(fl.takeError());
            } else {
              ArrayRef<uint8_t> old = img.bytesAt(r.getOffset());
              if (old.size() >= 4) {
                uint32_t v = uint32_t(old[0]) | uint32_t(old[1]) << 8 |
                             uint32_t(old[2]) << 16 | uint32_t(old[3]) << 24;
                v += uint32_t(*sv);
                uint8_t bytes[4] = {uint8_t(v), uint8_t(v >> 8),
                                    uint8_t(v >> 16), uint8_t(v >> 24)};
                img.writeBytes(r.getOffset(), bytes);
              }
              continue;
            }
          }
          if (type != kSlot && type != kGlob && type != kAbs32)
            continue;
          auto sym = r.getSymbol();
          if (sym == obj->symbol_end())
            continue;
          // A slot for a symbol the image defines (exported data or
          // functions in a shared object): its address.
          if (type != kAbs32) {
            Expected<uint64_t> sv = sym->getAddress();
            Expected<uint32_t> fl = sym->getFlags();
            bool defined = sv && fl && !(*fl & SymbolRef::SF_Undefined) && *sv;
            if (!sv)
              consumeError(sv.takeError());
            if (!fl)
              consumeError(fl.takeError());
            if (defined) {
              uint32_t v = uint32_t(*sv);
              uint8_t bytes[4] = {uint8_t(v), uint8_t(v >> 8), uint8_t(v >> 16),
                                  uint8_t(v >> 24)};
              img.writeBytes(r.getOffset(), bytes);
              continue;
            }
          }
          auto name = sym->getName();
          if (!name) {
            consumeError(name.takeError());
            continue;
          }
          if (!name->empty())
            img.imports[r.getOffset()] = name->str();
          continue;
        }
        const bool rv = img.archKind == Arch::RISCV64 ||
                        img.archKind == Arch::RISCV32;
        const unsigned pb = pointerBytes(img.archKind);
        bool slot = img.archKind == Arch::AArch64
                        ? type == ELF::R_AARCH64_JUMP_SLOT ||
                              type == ELF::R_AARCH64_GLOB_DAT
                    : rv ? type == ELF::R_RISCV_JUMP_SLOT
                         : type == ELF::R_X86_64_JUMP_SLOT ||
                               type == ELF::R_X86_64_GLOB_DAT;
        // Relocations the dynamic linker applies to data with the image at
        // its link address (base 0): RELATIVE slots hold their addend,
        // absolute 64-bit slots against a defined symbol S + A. Without
        // them pointer tables in shared objects and PIEs read as zeros.
        bool relative = img.archKind == Arch::AArch64
                            ? type == ELF::R_AARCH64_RELATIVE
                        : rv ? type == ELF::R_RISCV_RELATIVE
                             : type == ELF::R_X86_64_RELATIVE;
        bool abs64 = img.archKind == Arch::AArch64 ? type == ELF::R_AARCH64_ABS64
                     : rv ? type == (pb == 4 ? ELF::R_RISCV_32 : ELF::R_RISCV_64)
                          : type == ELF::R_X86_64_64;
        if (relative || abs64) {
          auto addend = ELFRelocationRef(r).getAddend();
          if (!addend) {
            consumeError(addend.takeError());
            continue;
          }
          uint64_t value = uint64_t(*addend);
          if (abs64) {
            auto sym = r.getSymbol();
            if (sym == obj->symbol_end())
              continue;
            Expected<uint64_t> sv = sym->getAddress();
            Expected<uint32_t> fl = sym->getFlags();
            if (!sv || !fl || (*fl & SymbolRef::SF_Undefined) || !*sv) {
              if (!sv)
                consumeError(sv.takeError());
              if (!fl)
                consumeError(fl.takeError());
              // RISC-V has no GLOB_DAT: GOT slots of imported data and
              // functions are R_RISCV_64 against the undefined symbol.
              auto name = sym->getName();
              if (name && !name->empty())
                (rv ? img.imports : img.dataImps)[r.getOffset()] = name->str();
              else if (!name)
                consumeError(name.takeError());
              continue;
            }
            value += *sv;
          }
          uint8_t bytes[8];
          for (unsigned k = 0; k < 8; ++k)
            bytes[k] = uint8_t(value >> (8 * k));
          img.writeBytes(r.getOffset(), ArrayRef<uint8_t>(bytes, pb));
          continue;
        }
        if (!slot)
          continue;
        auto sym = r.getSymbol();
        if (sym == obj->symbol_end())
          continue;
        // A slot for a symbol the image defines: its address (the local
        // definition; interposition by another library is not modelled).
        {
          Expected<uint64_t> sv = sym->getAddress();
          Expected<uint32_t> fl = sym->getFlags();
          bool defined = sv && fl && !(*fl & SymbolRef::SF_Undefined) && *sv;
          if (!sv)
            consumeError(sv.takeError());
          if (!fl)
            consumeError(fl.takeError());
          if (defined) {
            uint8_t bytes[8];
            for (unsigned k = 0; k < 8; ++k)
              bytes[k] = uint8_t(*sv >> (8 * k));
            img.writeBytes(r.getOffset(), ArrayRef<uint8_t>(bytes, pb));
            // `call [rip + slot]`, `ldr; blr` (-fno-plt) call it.
            if ((img.archKind == Arch::X86_64 || img.archKind == Arch::AArch64) && img.isExecutable(*sv))
              img.pltSlots[r.getOffset()] = *sv;
            continue;
          }
        }
        auto name = sym->getName();
        if (!name) {
          consumeError(name.takeError());
          continue;
        }
        img.imports[r.getOffset()] = name->str();
      }
  }
  std::sort(img.byAddr.begin(), img.byAddr.end());
  llvm::erase_if(img.funcs, [&](uint64_t a) { return !img.isExecutable(a); });
  llvm::sort(img.funcs);
  img.funcs.erase(std::unique(img.funcs.begin(), img.funcs.end()),
                  img.funcs.end());

  if (auto *elf = dyn_cast<ELFObjectFileBase>(obj)) {
    if (auto start = elf->getStartAddress())
      img.entry = *start;
    else
      consumeError(start.takeError());
    // Segments put at their physical addresses: the entry point may be one
    // already, or where it was linked.
    if (!img.isExecutable(img.entry))
      for (const LoadedRange &r : ranges)
        if (img.entry >= r.linked && img.entry - r.linked < r.size) {
          img.entry = r.at + (img.entry - r.linked);
          break;
        }
    if (img.archKind == Arch::BPF && img.entry == 0 && !img.funcs.empty())
      img.entry = img.funcs.front();
  }
  else if (auto *coff = dyn_cast<COFFObjectFile>(obj)) {
    img.peBase = coff->getImageBase();
    uint16_t subsystem = 0;
    if (const pe32plus_header *ph = coff->getPE32PlusHeader())
      subsystem = ph->Subsystem;
    else if (const pe32_header *ph = coff->getPE32Header())
      subsystem = ph->Subsystem;
    img.peProgram =
        !(coff->getCharacteristics() & COFF::IMAGE_FILE_DLL) &&
        (subsystem == COFF::IMAGE_SUBSYSTEM_WINDOWS_GUI ||
         subsystem == COFF::IMAGE_SUBSYSTEM_WINDOWS_CUI);
    img.peNative = subsystem == COFF::IMAGE_SUBSYSTEM_NATIVE;
    uint32_t hdrSize = 0;
    if (const auto *pe = coff->getPE32PlusHeader()) {
      img.entry = coff->getImageBase() + pe->AddressOfEntryPoint;
      hdrSize = pe->SizeOfHeaders;
    } else if (const auto *pe32 = coff->getPE32Header()) {
      img.entry = coff->getImageBase() + pe32->AddressOfEntryPoint;
      hdrSize = pe32->SizeOfHeaders;
    }
    if (hdrSize) {
      StringRef raw = coff->getData();
      size_t n = std::min<size_t>(hdrSize, raw.size());
      img.peHeaders.assign(raw.bytes_begin(), raw.bytes_begin() + n);
    }
    if (img.entry && img.isExecutable(img.entry)) {
      img.funcs.push_back(img.entry);
      llvm::sort(img.funcs);
      img.funcs.erase(std::unique(img.funcs.begin(), img.funcs.end()),
                      img.funcs.end());
    }
  }
  if (auto *mo = dyn_cast<MachOObjectFile>(obj))
    addMachO(img, *mo);
  // Firmware (e.g. a multi-blob MBN) can map a payload read-only that it
  // will run once remapped: an r-- PT_LOAD densely full of AArch64
  // prologues and returns is code, so discovery and lifting should treat
  // it as such. Gated so read-only data (no prologues) is never disturbed,
  // and only where the image already has real AArch64 code. If it packs whole
  // ELF files, those are mapped as programs of their own and it stays data.
  std::vector<uint64_t> embeddedEntries;
  if (img.archKind == Arch::AArch64) {
    bool haveCode = false;
    for (const Segment &s : img.segs)
      haveCode |= s.executable;
    std::vector<EmbeddedElf> embedded;
    for (Segment &s : img.segs) {
      if (!haveCode || s.executable || s.writable || s.bytes.size() < 0x1000)
        continue;
      uint64_t pro = 0, rets = 0;
      for (size_t i = 0; i + 4 <= s.bytes.size(); i += 4) {
        uint32_t w = support::endian::read32le(s.bytes.data() + i);
        if (w == 0xd503245f || w == 0xd503233f || w == 0xd50323bf)
          ++pro; // bti c, paciasp, pacibsp
        else if (w == 0xd65f03c0 || w == 0xd65f0bff || w == 0xd65f0fff)
          ++rets; // ret, retaa, retab
      }
      // At least three of each per 4 KiB (code runs ~8-20; data has none).
      if (pro >= 8 && rets >= 8 && pro * 4096 >= s.bytes.size() * 3 &&
          rets * 4096 >= s.bytes.size() * 3) {
        std::vector<Segment> sofar = img.segs;
        for (const EmbeddedElf &e : embedded)
          sofar.insert(sofar.end(), e.segs.begin(), e.segs.end());
        std::vector<EmbeddedElf> inside = mapEmbeddedElfs(s, sofar);
        for (EmbeddedElf &e : inside) {
          img.notes.push_back(("ELF file at 0x" + Twine::utohexstr(s.addr + e.offset) +
                               " in a read-only segment: mapped at 0x" +
                               Twine::utohexstr(e.segs.front().addr))
                                  .str());
          embedded.push_back(std::move(e));
        }
        if (!inside.empty())
          continue;
        s.executable = true;
        img.notes.push_back(
            ("read-only segment at 0x" + Twine::utohexstr(s.addr) +
             " holds code (" + Twine(pro) + " prologues, " + Twine(rets) +
             " returns): lifted as code")
                .str());
      }
    }
    for (EmbeddedElf &e : embedded) {
      std::move(e.segs.begin(), e.segs.end(), std::back_inserter(img.segs));
      img.imports.insert(e.imports.begin(), e.imports.end());
      img.relro.insert(img.relro.end(), e.relro.begin(), e.relro.end());
      if (e.entry)
        embeddedEntries.push_back(e.entry);
    }
    std::sort(img.segs.begin(), img.segs.end(),
              [](const Segment &a, const Segment &b) { return a.addr < b.addr; });
  }
  for (uint64_t e : embeddedEntries)
    img.addFunctionStart(e, "");
  img.addImportThunks();
  if (isa<ELFObjectFileBase>(obj))
    img.addEntryStubFunctions();
  return img;
}

bool BinaryImage::addFunctionStart(uint64_t a, StringRef name) {
  if (!isExecutable(a) || (archKind == Arch::AArch64 && a % 4 != 0))
    return false;
  bool added = false;
  if (!std::binary_search(funcs.begin(), funcs.end(), a)) {
    funcs.insert(std::upper_bound(funcs.begin(), funcs.end(), a), a);
    added = true;
  }
  if (!name.empty() && !symbolAt(a) && !symbols.count(name)) {
    symbols[name] = a;
    auto pos = std::lower_bound(byAddr.begin(), byAddr.end(), std::make_pair(a, std::string()));
    byAddr.insert(pos, {a, name.str()});
  }
  return added;
}

unsigned BinaryImage::addEntryStubFunctions() {
  if (archKind == Arch::AArch64)
    return addEntryStubFunctionsA64();
  if (archKind == Arch::RISCV64 || archKind == Arch::RISCV32)
    return addEntryStubFunctionsRV();
  if (archKind == Arch::X86_32 && entry && isExecutable(entry)) {
    // glibc i386 _start pushes __libc_start_main's arguments: the last
    // push is main, then argc, argv, init, fini (from the top).
    unsigned added = addFunctionStart(entry, "_start") ? 1 : 0;
    ZydisDecoder dec;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    std::vector<std::optional<uint64_t>> pushes;
    uint64_t pc = entry;
    for (unsigned n = 0; n < 32; ++n) {
      ArrayRef<uint8_t> b = bytesAt(pc);
      ZydisDecodedInstruction in;
      ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
      if (b.empty() ||
          ZYAN_FAILED(ZydisDecoderDecodeFull(&dec, b.data(), b.size(), &in, ops)))
        return added;
      uint64_t next = pc + in.length;
      if (in.mnemonic == ZYDIS_MNEMONIC_PUSH) {
        if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
          pushes.push_back(uint32_t(ops[0].imm.value.u));
        else
          pushes.push_back(std::nullopt);
      } else if (in.mnemonic == ZYDIS_MNEMONIC_CALL) {
        std::string target;
        if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
          uint64_t t = uint32_t(next + ops[0].imm.value.u);
          if (auto sy = symbolAt(t))
            target = *sy;
          else if (auto it = thunks.find(t); it != thunks.end())
            target = it->second;
        }
        ArrayRef<uint8_t> after = bytesAt(next);
        bool hltAfter = !after.empty() && after[0] == 0xF4;
        StringRef t = StringRef(target).split('@').first;
        if (t != "__libc_start_main" && !hltAfter)
          return added;
        auto arg = [&](size_t fromTop, StringRef name) {
          if (pushes.size() > fromTop)
            if (auto v = pushes[pushes.size() - 1 - fromTop];
                v && *v && isExecutable(*v) && addFunctionStart(*v, name))
              ++added;
        };
        arg(0, "main");
        arg(3, "__libc_csu_init");
        arg(4, "__libc_csu_fini");
        return added;
      } else if (in.meta.category == ZYDIS_CATEGORY_RET ||
                 in.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
        return added;
      }
      pc = next;
    }
    return added;
  }
  if (archKind != Arch::X86_64 || !entry || !isExecutable(entry))
    return 0;
  unsigned added = addFunctionStart(entry, "_start") ? 1 : 0;

  ZydisDecoder dec;
  ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  // Known constants in the argument registers (by their 64-bit register).
  std::map<ZydisRegister, uint64_t> known;
  auto widen = [](ZydisRegister r) { return ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r); };
  uint64_t pc = entry;
  for (unsigned n = 0; n < 32; ++n) {
    ArrayRef<uint8_t> b = bytesAt(pc);
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (b.empty() || ZYAN_FAILED(ZydisDecoderDecodeFull(&dec, b.data(), b.size(), &in, ops)))
      return added;
    uint64_t next = pc + in.length;
    auto setReg = [&](const ZydisDecodedOperand &dst, std::optional<uint64_t> v) {
      if (dst.type != ZYDIS_OPERAND_TYPE_REGISTER)
        return;
      ZydisRegister r = widen(dst.reg.value);
      if (v)
        known[r] = *v;
      else
        known.erase(r);
    };
    switch (in.mnemonic) {
    case ZYDIS_MNEMONIC_MOV:
      if (ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        uint64_t v = ops[1].imm.value.u;
        if (ops[0].size == 32)
          v &= 0xffffffffu; // a 32-bit write zero-extends
        setReg(ops[0], v);
      } else {
        setReg(ops[0], std::nullopt);
      }
      break;
    case ZYDIS_MNEMONIC_LEA:
      if (ops[1].mem.base == ZYDIS_REGISTER_RIP && ops[1].mem.index == ZYDIS_REGISTER_NONE)
        setReg(ops[0], next + uint64_t(ops[1].mem.disp.value));
      else
        setReg(ops[0], std::nullopt);
      break;
    case ZYDIS_MNEMONIC_XOR:
      if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
          widen(ops[0].reg.value) == widen(ops[1].reg.value))
        setReg(ops[0], 0);
      else
        setReg(ops[0], std::nullopt);
      break;
    case ZYDIS_MNEMONIC_CALL: {
      // The target: a direct call, or an indirect one through a GOT slot.
      std::string target;
      if (ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        uint64_t t = next + ops[0].imm.value.u;
        if (auto s = symbolAt(t))
          target = *s;
        else if (auto it = thunks.find(t); it != thunks.end())
          target = it->second;
      } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[0].mem.base == ZYDIS_REGISTER_RIP) {
        uint64_t slot = next + uint64_t(ops[0].mem.disp.value);
        if (auto it = imports.find(slot); it != imports.end())
          target = it->second;
      }
      StringRef t = StringRef(target).split('@').first; // "__libc_start_main@GLIBC_2.34"
      ArrayRef<uint8_t> after = bytesAt(next);
      bool hltAfter = !after.empty() && after[0] == 0xF4;
      if (t != "__libc_start_main" && !(target.empty() && hltAfter))
        return added;
      auto arg = [&](ZydisRegister r, StringRef name) {
        auto it = known.find(r);
        if (it != known.end() && it->second && addFunctionStart(it->second, name))
          ++added;
      };
      arg(ZYDIS_REGISTER_RDI, "main");
      arg(ZYDIS_REGISTER_RCX, "__libc_csu_init");
      arg(ZYDIS_REGISTER_R8, "__libc_csu_fini");
      return added;
    }
    case ZYDIS_MNEMONIC_JMP: case ZYDIS_MNEMONIC_RET: case ZYDIS_MNEMONIC_HLT:
      return added;
    default:
      // Anything else written to an argument register makes it unknown.
      for (unsigned i = 0; i < in.operand_count_visible; ++i)
        if (ops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
          setReg(ops[i], std::nullopt);
      break;
    }
    pc = next;
  }
  return added;
}

unsigned BinaryImage::addImportThunks() {
  if (archKind == Arch::AArch64)
    return addImportThunksA64();
  if (archKind == Arch::ARM)
    return addImportThunksARM();
  if (archKind == Arch::RISCV64 || archKind == Arch::RISCV32)
    return addImportThunksRV();
  if (archKind != Arch::X86_64 && archKind != Arch::X86_32)
    return 0;
  // i386 PIC stubs jump through ebx = the GOT (.got.plt).
  uint64_t got = 0;
  for (const Segment &sg : segs)
    if (sg.name == ".got.plt")
      got = sg.addr;
  // A slot that is no import but holds a function the image defines (the
  // loader wrote it: an exported, preemptible symbol): the entry stands for
  // that function.
  auto alias = [&](uint64_t a, uint64_t slot) {
    ArrayRef<uint8_t> v = bytesAt(slot);
    unsigned n = archKind == Arch::X86_64 ? 8 : 4;
    if (v.size() < n)
      return;
    uint64_t target = 0;
    for (unsigned k = 0; k < n; ++k)
      target |= uint64_t(v[k]) << (8 * k);
    if (target && target != a && isExecutable(target))
      addPltAlias(a, target, slot);
  };
  // The import a thunk at `a` jumps through: [48] FF 25 disp32 (x86-64:
  // rip-relative; i386: absolute), i386 PIC FF A3 disp32 ([ebx + disp]).
  auto thunkAt = [&](uint64_t a) -> std::optional<std::string> {
    if (!isExecutable(a))
      return std::nullopt;
    ArrayRef<uint8_t> b = bytesAt(a);
    if (archKind == Arch::X86_32) {
      if (b.size() < 6 || b[0] != 0xFF || (b[1] != 0x25 && b[1] != 0xA3))
        return std::nullopt;
      uint32_t d = uint32_t(b[2]) | uint32_t(b[3]) << 8 |
                   uint32_t(b[4]) << 16 | uint32_t(b[5]) << 24;
      if (b[1] == 0xA3 && !got)
        return std::nullopt;
      uint64_t slot = b[1] == 0x25 ? uint64_t(d) : uint32_t(got + d);
      auto it = imports.find(slot);
      if (it == imports.end()) {
        alias(a, slot);
        return std::nullopt;
      }
      return it->second;
    }
    unsigned p = 0;
    if (b.size() >= 1 && b[0] == 0x48)
      p = 1;
    if (b.size() < p + 6 || b[p] != 0xFF || b[p + 1] != 0x25)
      return std::nullopt;
    int32_t disp = int32_t(uint32_t(b[p + 2]) | uint32_t(b[p + 3]) << 8 |
                           uint32_t(b[p + 4]) << 16 | uint32_t(b[p + 5]) << 24);
    uint64_t slot = a + p + 6 + int64_t(disp);
    auto it = imports.find(slot);
    if (it == imports.end()) {
      alias(a, slot);
      return std::nullopt;
    }
    return it->second;
  };
  std::set<uint64_t> cands(funcs.begin(), funcs.end());
  // Targets of direct calls and jumps (E8/E9 rel32). A byte scan: what
  // matters is that the target is a thunk, which its own bytes decide.
  for (const Segment &sg : segs) {
    if (!sg.executable)
      continue;
    const std::vector<uint8_t> &b = sg.bytes;
    for (size_t i = 0; i + 5 <= b.size(); ++i) {
      if (b[i] != 0xE8 && b[i] != 0xE9)
        continue;
      int32_t rel = int32_t(uint32_t(b[i + 1]) | uint32_t(b[i + 2]) << 8 |
                            uint32_t(b[i + 3]) << 16 | uint32_t(b[i + 4]) << 24);
      uint64_t t = sg.addr + i + 5 + int64_t(rel);
      if (isExecutable(t) && bytesAt(t).size() >= 6) {
        ArrayRef<uint8_t> tb = bytesAt(t);
        if (tb[0] == 0xFF || (tb[0] == 0x48 && tb[1] == 0xFF))
          cands.insert(t);
      }
    }
  }
  unsigned added = 0;
  for (uint64_t a : cands) {
    if (thunks.count(a))
      continue;
    auto imp = thunkAt(a);
    if (!imp)
      continue;
    nameThunk(a, *imp);
    ++added;
  }
  return added;
}

void BinaryImage::addPltAlias(uint64_t entry, uint64_t target, uint64_t slot) {
  pltAliases[entry] = target;
  pltSlots[slot] = target;
  // A function start: a jump to it is a tail call (followed by the alias).
  if (!std::binary_search(funcs.begin(), funcs.end(), entry))
    funcs.insert(std::upper_bound(funcs.begin(), funcs.end(), entry), entry);
}

void BinaryImage::addExternalThunk(uint64_t a, std::string imp) {
  thunks[a] = imp;
  if (symbolAt(a))
    return;
  StringRef base = StringRef(imp).rsplit('!').second;
  if (base.empty())
    base = imp;
  auto pos = std::lower_bound(byAddr.begin(), byAddr.end(),
                              std::make_pair(a, std::string()));
  byAddr.insert(pos, {a, base.str()});
}

void BinaryImage::nameThunk(uint64_t a, const std::string &imp) {
  thunks[a] = imp;
  if (std::binary_search(funcs.begin(), funcs.end(), a) == false)
    funcs.insert(std::upper_bound(funcs.begin(), funcs.end(), a), a);
  if (symbolAt(a))
    return; // a real symbol wins
  StringRef base = StringRef(imp).rsplit('!').second;
  if (base.empty())
    base = imp;
  std::string name = base.str();
  for (unsigned n = 1; symbols.count(name); ++n)
    name = (base + "_" + Twine(n)).str();
  symbols[name] = a;
  auto pos = std::lower_bound(byAddr.begin(), byAddr.end(),
                              std::make_pair(a, std::string()));
  byAddr.insert(pos, {a, name});
}

//===--- AArch64 (decoded by bit patterns: Support does not link MC) ------===//

namespace {
/// A little-endian word, or 0 past the end of `b` (overlapping or
/// truncated sections in a hostile file leave fewer bytes than a scan
/// expects).
uint32_t word(ArrayRef<uint8_t> b) {
  if (b.size() < 4)
    return 0;
  return uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 |
         uint32_t(b[3]) << 24;
}
int64_t sext(uint64_t v, unsigned bits) {
  return int64_t(v << (64 - bits)) >> (64 - bits);
}
/// adrp xd: the page it computes at `pc`.
std::optional<uint64_t> adrpValue(uint32_t w, uint64_t pc) {
  if ((w & 0x9f000000) != 0x90000000)
    return std::nullopt;
  uint64_t imm = (uint64_t((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3);
  return (pc & ~0xfffull) + uint64_t(sext(imm, 21) << 12);
}
} // namespace

unsigned BinaryImage::addImportThunksA64() {
  // PLT entries: [bti c] adrp x16, P; ldr x17, [x16, #o]; add x16, x16, #o;
  // br x17. The GOT slot is P + o.
  unsigned added = 0;
  for (const Segment &sg : segs) {
    if (!sg.executable)
      continue;
    uint64_t start = (sg.addr + 3) & ~3ull;
    for (uint64_t a = start; a + 12 <= sg.addr + sg.bytes.size(); a += 4) {
      ArrayRef<uint8_t> b = bytesAt(a);
      if (b.size() < 12)
        continue;
      uint32_t w0 = word(b);
      auto page = adrpValue(w0, a);
      if (!page || (w0 & 31) != 16)
        continue;
      uint32_t w1 = word(b.drop_front(4)), w3 = b.size() < 16 ? 0 : word(b.drop_front(12));
      // Windows: adrp x16, P; ldr x16, [x16, #o]; br x16.
      if (peFormat && (w1 & 0xffc003ff) == 0xf9400210 && word(b.drop_front(8)) == 0xd61f0200) {
        auto it = imports.find(*page + ((w1 >> 10) & 0xfff) * 8);
        if (it != imports.end() && !thunks.count(a)) {
          nameThunk(a, it->second);
          ++added;
        }
        continue;
      }
      if ((w1 & 0xffc003ff) != 0xf9400211 || w3 != 0xd61f0220)
        continue;
      uint64_t slot = *page + ((w1 >> 10) & 0xfff) * 8;
      // With BTI the entry starts one instruction earlier.
      uint64_t entryAddr = a;
      if (a >= sg.addr + 4 && word(bytesAt(a - 4)) == 0xd503245f)
        entryAddr = a - 4;
      auto it = imports.find(slot);
      if (it == imports.end()) {
        // A slot holding a function the image defines: an alias of it.
        ArrayRef<uint8_t> v = bytesAt(slot);
        if (v.size() >= 8) {
          uint64_t target = 0;
          for (unsigned k = 0; k < 8; ++k)
            target |= uint64_t(v[k]) << (8 * k);
          if (target && target != entryAddr && isExecutable(target))
            addPltAlias(entryAddr, target, slot);
        }
        continue;
      }
      if (thunks.count(entryAddr))
        continue;
      nameThunk(entryAddr, it->second);
      ++added;
    }
  }
  return added;
}

unsigned BinaryImage::addImportThunksARM() {
  if (imports.empty())
    return 0;
  // A32 PLT entries (lld, bfd): add ip, pc, #a; add ip, ip, #b;
  // ldr pc, [ip, #c]!. The GOT slot is the entry + 8 + a + b + c.
  auto modImm = [](uint32_t w) {
    uint32_t i8 = w & 0xff, rot = 2 * ((w >> 8) & 15);
    return rot ? (i8 >> rot) | (i8 << (32 - rot)) : i8;
  };
  unsigned added = 0;
  for (const Segment &sg : segs) {
    if (!sg.executable)
      continue;
    uint64_t start = (sg.addr + 3) & ~3ull;
    for (uint64_t a = start; a + 12 <= sg.addr + sg.bytes.size(); a += 4) {
      ArrayRef<uint8_t> b = bytesAt(a);
      uint32_t w0 = word(b), w1 = word(b.drop_front(4)),
               w2 = word(b.drop_front(8));
      if ((w0 & 0xfffff000) != 0xe28fc000 || (w1 & 0xfffff000) != 0xe28cc000 ||
          (w2 & 0xfffff000) != 0xe5bcf000)
        continue;
      uint64_t slot =
          uint32_t(a + 8 + modImm(w0) + modImm(w1) + (w2 & 0xfff));
      auto it = imports.find(slot);
      if (it == imports.end()) {
        // A slot for a function the image defines holds its address (the
        // loader wrote it): the entry stands for that function.
        ArrayRef<uint8_t> v = bytesAt(slot);
        if (v.size() >= 4) {
          uint64_t target = (uint32_t(v[0]) | uint32_t(v[1]) << 8 |
                             uint32_t(v[2]) << 16 | uint32_t(v[3]) << 24) &
                            ~1u;
          if (target && isExecutable(target))
            addPltAlias(a, target, slot);
        }
        continue;
      }
      if (thunks.count(a))
        continue;
      nameThunk(a, it->second);
      ++added;
    }
  }
  return added;
}

unsigned BinaryImage::addEntryStubFunctionsA64() {
  if (!entry || !isExecutable(entry))
    return 0;
  unsigned added = addFunctionStart(entry, "_start") ? 1 : 0;
  // Constants in x0-x30 while following _start (and direct branches, as
  // Bionic's _start does into _start_main) to the libc entry call:
  // glibc __libc_start_main(main, argc, argv, init, fini, ...), Bionic
  // __libc_init(raw_args, onexit, main, structors).
  std::map<unsigned, uint64_t> known;
  // glibc's _start passes on rtld_fini, x0 at entry: `mov x5, x0`. Without
  // it, a call to an unnamed function is any call (firmware that logs a
  // string first), not one of __libc_start_main.
  bool passesRtldFini = false;
  uint64_t pc = entry;
  for (unsigned n = 0; n < 64 && isExecutable(pc); ++n) {
    ArrayRef<uint8_t> b = bytesAt(pc);
    if (b.size() < 4)
      return added;
    uint32_t w = word(b);
    unsigned rd = w & 31, rn = (w >> 5) & 31;
    uint64_t next = pc + 4;
    if (auto page = adrpValue(w, pc)) {
      known[rd] = *page;
    } else if ((w & 0x9f000000) == 0x10000000) { // adr
      uint64_t imm = (uint64_t((w >> 5) & 0x7ffff) << 2) | ((w >> 29) & 3);
      known[rd] = pc + uint64_t(sext(imm, 21));
    } else if ((w & 0xff800000) == 0x91000000) { // add xd, xn, #imm
      auto it = known.find(rn);
      uint64_t imm = uint64_t((w >> 10) & 0xfff) << ((w >> 22) & 1 ? 12 : 0);
      if (it != known.end() && rn != 31)
        known[rd] = it->second + imm;
      else
        known.erase(rd);
    } else if ((w & 0xffc00000) == 0xf9400000) { // ldr xt, [xn, #imm]
      // A GOT slot holding a local address (PIE: main through the GOT).
      auto it = known.find(rn);
      std::optional<uint64_t> v;
      if (it != known.end() && rn != 31) {
        uint64_t slot = it->second + ((w >> 10) & 0xfff) * 8;
        ArrayRef<uint8_t> sb = readOnlyBytes(slot, 8);
        if (sb.empty() && isExecutable(slot) == false)
          if (const Segment *s = segmentFor(slot))
            if (slot + 8 <= s->addr + s->bytes.size())
              sb = ArrayRef<uint8_t>(s->bytes).slice(slot - s->addr, 8);
        if (sb.size() == 8) {
          uint64_t x = 0;
          for (int i = 7; i >= 0; --i)
            x = x << 8 | sb[i];
          if (x && isExecutable(x))
            v = x;
        }
      }
      if (v)
        known[rd] = *v;
      else
        known.erase(rd);
    } else if ((w & 0xffe0ffe0) == 0xaa0003e0) { // mov xd, xm
      unsigned rm = (w >> 16) & 31;
      auto it = known.find(rm);
      if (rd == 5 && rm == 0 && it == known.end())
        passesRtldFini = true;
      if (it != known.end() && rm != 31)
        known[rd] = it->second;
      else
        known.erase(rd);
    } else if ((w & 0xfc000000) == 0x14000000) { // b: follow
      next = pc + uint64_t(sext(w & 0x3ffffff, 26) * 4);
    } else if ((w & 0xfc000000) == 0x94000000) { // bl
      uint64_t t = pc + uint64_t(sext(w & 0x3ffffff, 26) * 4);
      std::string target;
      if (auto it = thunks.find(t); it != thunks.end())
        target = it->second;
      else if (auto s = symbolAt(t))
        target = *s;
      StringRef tn = StringRef(target).split('@').first;
      auto arg = [&](unsigned r, StringRef name) {
        auto it = known.find(r);
        if (it != known.end() && it->second && addFunctionStart(it->second, name))
          ++added;
      };
      if (tn == "__libc_init") {
        arg(2, "main");
        return added;
      }
      if (tn == "__libc_start_main" || (target.empty() && passesRtldFini && known.count(0))) {
        arg(0, "main");
        arg(3, "__libc_csu_init");
        arg(4, "__libc_csu_fini");
        return added;
      }
      // Some other call: argument registers are clobbered.
      for (unsigned r = 0; r <= 18; ++r)
        known.erase(r);
      known.erase(30);
    } else if ((w & 0xfffffc1f) == 0xd65f0000 || (w & 0xffe0001f) == 0xd4200000) {
      return added; // ret, brk
    } else {
      // Other writes: forget the destination (rd for most encodings).
      known.erase(rd);
    }
    pc = next;
  }
  return added;
}

//===--- RISC-V (decoded by bit patterns: Support does not link MC) -------===//

namespace {
/// The fields of a 32-bit RISC-V instruction.
struct RvWord {
  uint32_t w;
  unsigned opcode() const { return w & 0x7f; }
  unsigned rd() const { return (w >> 7) & 31; }
  unsigned rs1() const { return (w >> 15) & 31; }
  unsigned funct3() const { return (w >> 12) & 7; }
  int64_t immI() const { return sext(w >> 20, 12); }
  int64_t immU() const { return sext(w & 0xfffff000u, 32); }
  int64_t immJ() const {
    uint64_t v = ((w >> 31) & 1) << 20 | ((w >> 21) & 0x3ff) << 1 |
                 ((w >> 20) & 1) << 11 | ((w >> 12) & 0xff) << 12;
    return sext(v, 21);
  }
  bool isAuipc() const { return opcode() == 0x17; }
  bool isLui() const { return opcode() == 0x37; }
  bool isAddi() const { return opcode() == 0x13 && funct3() == 0; }
  bool isLd() const { return opcode() == 0x03 && funct3() == 3; }
  bool isLw() const { return opcode() == 0x03 && funct3() == 2; }
  bool isJal() const { return opcode() == 0x6f; }
  bool isJalr() const { return opcode() == 0x67 && funct3() == 0; }
};
/// c.j offset (bits 12..2: [11|4|9:8|10|6|7|3:1|5]).
int64_t rvCjOffset(uint16_t h) {
  uint64_t v = ((h >> 12) & 1) << 11 | ((h >> 11) & 1) << 4 |
               ((h >> 9) & 3) << 8 | ((h >> 8) & 1) << 10 |
               ((h >> 7) & 1) << 6 | ((h >> 6) & 1) << 7 |
               ((h >> 3) & 7) << 1 | ((h >> 2) & 1) << 5;
  return sext(v, 12);
}
} // namespace

unsigned BinaryImage::addImportThunksRV() {
  // PLT entries (lld and bfd): auipc t3, hi; ld t3, lo(t3) (lw on RV32);
  // jalr t1, t3; nop. The GOT slot is the entry + hi + lo.
  const unsigned pb = pointerBytes(archKind);
  const uint64_t mask = pb == 4 ? 0xffffffffull : ~0ull;
  unsigned added = 0;
  for (const Segment &sg : segs) {
    if (!sg.executable)
      continue;
    uint64_t start = (sg.addr + 3) & ~3ull;
    for (uint64_t a = start; a + 16 <= sg.addr + sg.bytes.size(); a += 4) {
      ArrayRef<uint8_t> b = bytesAt(a);
      if (b.size() < 16)
        continue;
      RvWord w0{word(b)}, w1{word(b.drop_front(4))};
      if (!w0.isAuipc() || w0.rd() != 28 ||
          !(pb == 4 ? w1.isLw() : w1.isLd()) || w1.rd() != 28 ||
          w1.rs1() != 28 || word(b.drop_front(8)) != 0x000e0367)
        continue;
      uint64_t slot = (a + uint64_t(w0.immU()) + uint64_t(w1.immI())) & mask;
      auto it = imports.find(slot);
      if (it == imports.end()) {
        ArrayRef<uint8_t> v = bytesAt(slot);
        if (v.size() >= pb) {
          uint64_t target = 0;
          for (unsigned k = 0; k < pb; ++k)
            target |= uint64_t(v[k]) << (8 * k);
          if (target && target != a && isExecutable(target))
            addPltAlias(a, target, slot);
        }
        continue;
      }
      if (thunks.count(a))
        continue;
      nameThunk(a, it->second);
      ++added;
    }
  }
  return added;
}

unsigned BinaryImage::addEntryStubFunctionsRV() {
  if (auto g = symbolAddress("__global_pointer$"))
    rvGp = *g;
  if (!entry || !isExecutable(entry))
    return 0;
  unsigned added = addFunctionStart(entry, "_start") ? 1 : 0;
  // Constants in x1-x31 while following _start (and c.j/j, as Bionic's
  // _start does into _start_main) to the libc entry call: glibc
  // __libc_start_main(main, argc, argv, init, fini, ...) in a0, Bionic
  // __libc_init(raw_args, onexit, main, structors) in a2. glibc's _start
  // first calls load_gp (`lla gp, __global_pointer$; ret`), which gives
  // gp when the symbol is stripped.
  // RV32: values wrap at 32 bits, GOT slots are 4 bytes (lw), and the
  // compressed jal (c.jal, RV64's c.addiw) is a call.
  const unsigned pb = pointerBytes(archKind);
  const uint64_t mask = pb == 4 ? 0xffffffffull : ~0ull;
  std::map<unsigned, uint64_t> known;
  auto slotValue = [&](uint64_t slot) -> std::optional<uint64_t> {
    const Segment *s = segmentFor(slot);
    if (!s || slot + pb > s->addr + s->bytes.size())
      return std::nullopt;
    uint64_t x = 0;
    for (int i = int(pb) - 1; i >= 0; --i)
      x = x << 8 | s->bytes[slot - s->addr + i];
    if (x && isExecutable(x))
      return x;
    return std::nullopt;
  };
  // load_gp: auipc gp, hi; addi gp, gp, lo; ret.
  auto loadGp = [&](uint64_t t) -> std::optional<uint64_t> {
    ArrayRef<uint8_t> b = bytesAt(t);
    if (b.size() < 8)
      return std::nullopt;
    RvWord w0{word(b)}, w1{word(b.drop_front(4))};
    if (w0.isAuipc() && w0.rd() == 3 && w1.isAddi() && w1.rd() == 3 &&
        w1.rs1() == 3)
      return (t + uint64_t(w0.immU()) + uint64_t(w1.immI())) & mask;
    return std::nullopt;
  };
  auto set = [&](unsigned r, std::optional<uint64_t> v) {
    if (!r)
      return;
    if (v)
      known[r] = *v & mask;
    else
      known.erase(r);
  };
  auto get = [&](unsigned r) -> std::optional<uint64_t> {
    if (!r)
      return 0;
    auto it = known.find(r);
    if (it == known.end())
      return std::nullopt;
    return it->second;
  };
  // A call to `t` (if known): main from the libc entry's arguments (true:
  // done), load_gp, or the caller-saved registers are clobbered.
  auto onCall = [&](std::optional<uint64_t> t) -> bool {
    std::string target;
    if (t) {
      if (auto it = thunks.find(*t); it != thunks.end())
        target = it->second;
      else if (auto s = symbolAt(*t))
        target = *s;
    }
    StringRef tn = StringRef(target).split('@').first;
    auto arg = [&](unsigned r, StringRef name) {
      auto v = get(r);
      if (v && *v && isExecutable(*v) && addFunctionStart(*v, name))
        ++added;
    };
    auto code = [&](unsigned r) {
      auto v = get(r);
      return v && *v && isExecutable(*v);
    };
    // Stripped static binaries: the first call with code in a0 (glibc)
    // or, with a0 unknown (Bionic passes the raw arguments' address),
    // in a2.
    if (tn == "__libc_init" || (target.empty() && !get(10) && code(12))) {
      arg(12, "main");
      return true;
    }
    if (tn == "__libc_start_main" || (target.empty() && code(10))) {
      arg(10, "main");
      arg(13, "__libc_csu_init");
      arg(14, "__libc_csu_fini");
      return true;
    }
    if (t && !rvGp)
      if (auto g = loadGp(*t)) {
        rvGp = *g;
        if (target.empty() && addFunctionStart(*t, "load_gp"))
          ++added;
      }
    // Some other call: the caller-saved registers are clobbered.
    for (unsigned r = 1; r <= 31; ++r)
      if (r != 2 && r != 3 && r != 4 && r != 8 && r != 9 &&
          !(r >= 18 && r <= 27))
        known.erase(r);
    return false;
  };
  uint64_t pc = entry;
  for (unsigned n = 0; n < 64 && isExecutable(pc); ++n) {
    ArrayRef<uint8_t> b = bytesAt(pc);
    if (b.size() < 2)
      return added;
    if ((b[0] & 3) != 3) {
      // Compressed.
      uint16_t h = uint16_t(b[0] | b[1] << 8);
      unsigned op = h & 3, f3 = h >> 13, rd = (h >> 7) & 31,
               rs2 = (h >> 2) & 31;
      uint64_t next = pc + 2;
      if (pb == 4 && op == 1 && f3 == 1) { // c.jal
        if (onCall((pc + uint64_t(rvCjOffset(h))) & mask))
          return added;
      } else if (op == 1 && f3 == 2) { // c.li
        set(rd, uint64_t(sext(((h >> 12) & 1) << 5 | rs2, 6)));
      } else if (op == 1 && f3 == 0) { // c.addi
        auto v = get(rd);
        set(rd, v ? std::optional<uint64_t>(
                        *v + uint64_t(sext(((h >> 12) & 1) << 5 | rs2, 6)))
                  : std::nullopt);
      } else if (op == 1 && f3 == 5) { // c.j: follow
        next = (pc + uint64_t(rvCjOffset(h))) & mask;
      } else if (op == 2 && (h >> 12) == 8 && rs2 != 0) { // c.mv
        set(rd, get(rs2));
      } else if (op == 2 && (h >> 12) == 8 && rs2 == 0) { // c.jr
        return added;
      } else if (op == 2 && (h >> 12) == 9 && rd == 0 && rs2 == 0) {
        return added; // c.ebreak
      } else if (op == 2 && (h >> 12) == 9 && rs2 == 0) { // c.jalr
        for (unsigned r = 1; r <= 31; ++r)
          if (r != 2 && r != 3 && r != 4 && r != 8 && r != 9 &&
              !(r >= 18 && r <= 27))
            known.erase(r);
      } else if (op == 0 || (op == 1 && (f3 == 4))) {
        // CIW/CL/CS and the CA/CB arithmetic: rd' in bits 4:2 or 9:7.
        known.erase(8 + ((h >> 2) & 7));
        known.erase(8 + ((h >> 7) & 7));
      } else if (op == 1 && (f3 == 6 || f3 == 7)) {
        // c.beqz/c.bnez: fall through.
      } else if (op == 2 && (f3 == 5 || f3 == 6 || f3 == 7)) {
        // Stores to the stack (c.fsdsp, c.swsp, c.sdsp).
      } else {
        known.erase(rd);
      }
      pc = next;
      continue;
    }
    RvWord w{word(b)};
    uint64_t next = pc + 4;
    if (w.isAuipc()) {
      set(w.rd(), pc + uint64_t(w.immU()));
    } else if (w.isLui()) {
      set(w.rd(), uint64_t(w.immU()));
    } else if (w.isAddi()) {
      auto v = get(w.rs1());
      set(w.rd(), v ? std::optional<uint64_t>(*v + uint64_t(w.immI()))
                    : std::nullopt);
    } else if (pb == 4 ? w.isLw() : w.isLd()) {
      // A GOT slot holding a local address (PIE: main through the GOT).
      auto v = get(w.rs1());
      set(w.rd(), v ? slotValue(*v + uint64_t(w.immI())) : std::nullopt);
    } else if (w.isJal() && w.rd() == 0) {
      next = (pc + uint64_t(w.immJ())) & mask;
    } else if (w.isJal() || (w.isJalr() && w.rd() == 1)) {
      std::optional<uint64_t> t;
      if (w.isJal())
        t = pc + uint64_t(w.immJ());
      else if (auto v = get(w.rs1()))
        t = (*v + uint64_t(w.immI())) & ~1ull;
      if (onCall(t ? std::optional<uint64_t>(*t & mask) : std::nullopt))
        return added;
    } else if (w.isJalr() || w.w == 0x00100073) {
      return added; // jumps, returns, ebreak
    } else if (w.opcode() != 0x23 && w.opcode() != 0x27 &&
               w.opcode() != 0x63) {
      // Other writes (not stores or branches): forget the destination.
      known.erase(w.rd());
    }
    pc = next;
  }
  return added;
}

BinaryImage BinaryImage::fromBytes(uint64_t addr, std::vector<uint8_t> bytes,
                                   Arch arch) {
  BinaryImage img;
  img.archKind = arch;
  img.hardFloat = arch == Arch::RISCV64 || arch == Arch::RISCV32; // LP64D
  Segment seg;
  seg.addr = addr;
  seg.bytes = std::move(bytes);
  seg.executable = true;
  seg.writable = true;
  img.segs.push_back(std::move(seg));
  img.entry = addr;
  return img;
}

const BinaryImage::Segment *BinaryImage::segmentFor(uint64_t addr) const {
  auto it = std::upper_bound(
      segs.begin(), segs.end(), addr,
      [](uint64_t a, const Segment &s) { return a < s.addr; });
  if (it == segs.begin())
    return nullptr;
  --it;
  if (addr >= it->addr + it->bytes.size())
    return nullptr;
  return &*it;
}

/// The dump's bytes at `addr` where its memory is readable (all of them
/// if the dump lists no protections).
static ArrayRef<uint8_t> dumpBytes(const MiniDump *d, uint64_t addr) {
  if (!d)
    return {};
  if (!d->regions().empty()) {
    const MiniDump::Region *g = d->regionFor(addr);
    if (!g || !g->readable())
      return {};
    ArrayRef<uint8_t> b = d->bytesAt(addr);
    return b.take_front(std::min<uint64_t>(b.size(), g->addr + g->size - addr));
  }
  return d->bytesAt(addr);
}

ArrayRef<uint8_t> BinaryImage::bytesAt(uint64_t addr) const {
  const Segment *s = segmentFor(addr);
  if (!s)
    return dumpBytes(dumpMem.get(), addr);
  return ArrayRef<uint8_t>(s->bytes).drop_front(addr - s->addr);
}

std::optional<std::string> BinaryImage::importAt(uint64_t addr) const {
  auto it = imports.find(addr);
  if (it == imports.end())
    return std::nullopt;
  return it->second;
}

ArrayRef<uint8_t> BinaryImage::readOnlyBytes(uint64_t addr,
                                             size_t size) const {
  if (mayProtect)
    return {};
  const Segment *s = segmentFor(addr);
  if (!s && dumpMem) {
    // Outside the image: read-only pages of a loaded image (system DLL
    // code and constants: the same bytes on every run of that machine).
    const MiniDump::Region *g = dumpMem->regionFor(addr);
    if (!g || g->type != MiniDump::kMemImage || g->writable() || !g->readable() ||
        addr + size > g->addr + g->size)
      return {};
    return dumpMem->bytes(addr, size);
  }
  if (!s || addr - s->addr + size > s->bytes.size())
    return {};
  if (s->writable) {
    bool inRelro = false;
    for (auto [lo, hi] : relro)
      if (addr >= lo && addr + size <= hi)
        inRelro = true;
    if (!inRelro)
      return {};
  }
  // Import slots (8 bytes) are filled by the loader.
  auto it = imports.upper_bound(addr + size - 1);
  if (it != imports.begin() && std::prev(it)->first + 8 > addr)
    return {};
  return ArrayRef<uint8_t>(s->bytes).slice(addr - s->addr, size);
}

ArrayRef<uint8_t> BinaryImage::mappedBytes(uint64_t addr, size_t size) const {
  const Segment *s = segmentFor(addr);
  if (!s) {
    ArrayRef<uint8_t> b = dumpBytes(dumpMem.get(), addr);
    return b.size() >= size ? b.take_front(size) : ArrayRef<uint8_t>();
  }
  if (addr - s->addr + size > s->bytes.size())
    return {};
  auto it = imports.upper_bound(addr + size - 1);
  if (it != imports.begin() && std::prev(it)->first + 8 > addr)
    return {};
  return ArrayRef<uint8_t>(s->bytes).slice(addr - s->addr, size);
}

void BinaryImage::writeBytes(uint64_t addr, ArrayRef<uint8_t> bytes) {
  for (Segment &s : segs) {
    uint64_t lo = std::max(addr, s.addr);
    uint64_t hi = std::min(addr + bytes.size(), s.addr + s.bytes.size());
    if (lo >= hi)
      continue;
    std::copy(bytes.begin() + (lo - addr), bytes.begin() + (hi - addr),
              s.bytes.begin() + (lo - s.addr));
  }
}

void BinaryImage::addSegment(uint64_t addr, ArrayRef<uint8_t> bytes,
                             std::string name, bool writable, bool executable) {
  if (bytes.empty())
    return;
  uint64_t end = addr + bytes.size();
  for (const Segment &s : segs)
    if (addr < s.addr + s.bytes.size() && s.addr < end)
      return;
  Segment seg;
  seg.addr = addr;
  seg.name = std::move(name);
  seg.bytes.assign(bytes.begin(), bytes.end());
  seg.writable = writable;
  seg.executable = executable;
  auto it = std::lower_bound(
      segs.begin(), segs.end(), addr,
      [](const Segment &s, uint64_t a) { return s.addr < a; });
  segs.insert(it, std::move(seg));
}

void BinaryImage::markWritable(uint64_t addr, uint64_t size) {
  for (Segment &s : segs)
    if (addr < s.addr + s.bytes.size() && s.addr < addr + size)
      s.writable = true;
}

bool BinaryImage::isExecutable(uint64_t addr) const {
  const Segment *s = segmentFor(addr);
  if (!s && dumpMem) {
    const MiniDump::Region *g = dumpMem->regionFor(addr);
    return g && g->executable() && !dumpMem->bytesAt(addr).empty();
  }
  return s && s->executable;
}

bool BinaryImage::isGuardDispatchSlot(uint64_t slot) const {
  if (peGuardDispatch && slot == peGuardDispatch)
    return true;
  if (archKind != Arch::X86_64 || importAt(slot))
    return false;
  llvm::ArrayRef<uint8_t> b = bytesAt(slot);
  if (b.size() < 8)
    return false;
  uint64_t target = llvm::support::endian::read64le(b.data());
  if (!isExecutable(target))
    return false;
  llvm::ArrayRef<uint8_t> tb = bytesAt(target);
  return tb.size() >= 2 && tb[0] == 0xFF && tb[1] == 0xE0; // jmp rax
}

bool BinaryImage::isGuardCheckSlot(uint64_t slot) const {
  return peGuardCheck && slot == peGuardCheck;
}

bool BinaryImage::isSecurityCheckCookie(uint64_t addr) const {
  if (auto s = symbolAt(addr)) {
    llvm::StringRef sym(*s);
    if (sym == "__security_check_cookie" || sym == "_security_check_cookie" ||
        sym.ends_with(".__security_check_cookie"))
      return true;
  }
  if (!isExecutable(addr))
    return false;
  llvm::ArrayRef<uint8_t> b = bytesAt(addr);
  // Follow a single jmp rel32 thunk (incremental / LTCG linker stub).
  if (b.size() >= 5 && b[0] == 0xE9) {
    int32_t rel = static_cast<int32_t>(llvm::support::endian::read32le(b.data() + 1));
    addr = addr + 5 + int64_t(rel);
    if (!isExecutable(addr))
      return false;
    b = bytesAt(addr);
  }
  if (archKind == Arch::X86_64) {
    // MSVC x64 __security_check_cookie:
    //   48 3b 0d <disp32>  cmp rcx, [rip + disp32]  (or 48 39 0d)
    //   75 <rel8> / 0f 85 <rel32>  jne __report_gsfailure
    //   48 c1 c1 10        rol rcx, 16
    if (b.size() >= 9 && b[0] == 0x48 && (b[1] == 0x3B || b[1] == 0x39) && b[2] == 0x0D) {
      int32_t disp = static_cast<int32_t>(llvm::support::endian::read32le(b.data() + 3));
      uint64_t cookieVa = addr + 7 + int64_t(disp);
      bool hasJne = (b[7] == 0x75) || (b.size() >= 13 && b[7] == 0x0F && b[8] == 0x85);
      if (!hasJne)
        return false;
      if (peSecurityCookie && cookieVa == peSecurityCookie)
        return true;
      size_t afterJne = (b[7] == 0x75) ? 9 : 13;
      if (b.size() >= afterJne + 4 && b[afterJne] == 0x48 &&
          b[afterJne + 1] == 0xC1 && b[afterJne + 2] == 0xC1 &&
          b[afterJne + 3] == 0x10)
        return true;
    }
  } else if (archKind == Arch::X86_32) {
    // MSVC x86 __security_check_cookie:
    //   3b 0d <imm32>      cmp ecx, [imm32]  (or 39 0d)
    //   75 <rel8> / 0f 85  jne __report_gsfailure
    if (peSecurityCookie && b.size() >= 8 && (b[0] == 0x3B || b[0] == 0x39) &&
        b[1] == 0x0D) {
      uint32_t cookieVa = llvm::support::endian::read32le(b.data() + 2);
      bool hasJne = (b[6] == 0x75) || (b.size() >= 12 && b[6] == 0x0F && b[7] == 0x85);
      if (hasJne && cookieVa == peSecurityCookie)
        return true;
    }
  }
  return false;
}

bool BinaryImage::isChkstkHelper(uint64_t addr) const {
  if (auto s = symbolAt(addr)) {
    llvm::StringRef sym(*s);
    if (sym == "__chkstk" || sym == "_chkstk" || sym == "___chkstk_ms" ||
        sym == "__alloca_probe" || sym == "__alloca_probe_16" ||
        sym.ends_with(".__chkstk"))
      return true;
  }
  if (archKind != Arch::X86_64 || !isExecutable(addr))
    return false;
  llvm::ArrayRef<uint8_t> b = bytesAt(addr);
  // MSVC x64 __chkstk prologue:
  //   48 83 ec 10           sub rsp, 0x10
  //   4c 89 14 24           mov [rsp], r10
  //   4c 89 5c 24 08        mov [rsp+8], r11
  static constexpr uint8_t kChkstk[13] = {
      0x48, 0x83, 0xEC, 0x10, 0x4C, 0x89, 0x14, 0x24,
      0x4C, 0x89, 0x5C, 0x24, 0x08};
  return b.size() >= sizeof(kChkstk) &&
         std::memcmp(b.data(), kChkstk, sizeof(kChkstk)) == 0;
}

bool BinaryImage::isReturnPreservingHelper(uint64_t addr) const {
  return isSecurityCheckCookie(addr) || isChkstkHelper(addr);
}

llvm::Error BinaryImage::attachMemoryDump(std::shared_ptr<const MiniDump> dump) {
  if (!dump) {
    dumpMem.reset();
    return llvm::Error::success();
  }
  if (!peFormat)
    return llvm::createStringError(std::errc::invalid_argument,
                                   "a Windows memory dump needs a PE image");
  if ((dump->arch() == MiniDump::Arch::X86_64 && archKind != Arch::X86_64) ||
      (dump->arch() == MiniDump::Arch::X86 && archKind != Arch::X86_32) ||
      (dump->arch() == MiniDump::Arch::ARM64 && archKind != Arch::AArch64))
    return llvm::createStringError(std::errc::invalid_argument,
                                   "the dump is of another architecture than the binary");
  // The image's module in the dump: loaded at the image base.
  const MiniDump::Module *mod = dump->moduleFor(peBase);
  if (!mod || mod->base != peBase) {
    std::string where;
    if (const MiniDump::Module *main = dump->mainModule())
      where = " (" + main->name().str() + " is at 0x" + llvm::utohexstr(main->base) + ")";
    return llvm::createStringError(
        std::errc::invalid_argument,
        "the dump has no module at the binary's image base 0x%s%s: open the dump itself, "
        "which takes the module from the dump at its run-time address",
        llvm::utohexstr(peBase).c_str(), where.c_str());
  }
  // The sections take the bytes the process had.
  unsigned changed = 0;
  for (Segment &s : segs)
    for (uint64_t a = s.addr; a < s.addr + s.bytes.size();) {
      ArrayRef<uint8_t> b = dump->bytesAt(a);
      if (b.empty()) {
        a = (a | 0xfff) + 1; // a page not in the dump
        continue;
      }
      uint64_t n = std::min<uint64_t>(b.size(), s.addr + s.bytes.size() - a);
      if (!std::equal(b.begin(), b.begin() + n, s.bytes.begin() + (a - s.addr))) {
        std::copy(b.begin(), b.begin() + n, s.bytes.begin() + (a - s.addr));
        ++changed;
      }
      a += n;
    }
  dumpMem = std::move(dump);
  notes.push_back("memory of a running process from " +
                  llvm::sys::path::filename(dumpMem->path()).str() + " (" +
                  std::to_string(dumpMem->ranges().size()) + " ranges, " +
                  std::to_string(dumpMem->memoryBytes() >> 20) + " MiB" +
                  (changed ? ", sections updated from it" : "") +
                  "): lifted as a memory snapshot, see Deobfuscation");
  return llvm::Error::success();
}

std::optional<uint64_t> BinaryImage::symbolAddress(StringRef name) const {
  auto it = symbols.find(name);
  if (it == symbols.end())
    return std::nullopt;
  return it->second;
}

std::optional<std::string> BinaryImage::symbolAt(uint64_t addr) const {
  auto it = std::lower_bound(byAddr.begin(), byAddr.end(),
                             std::make_pair(addr, std::string()));
  if (it != byAddr.end() && it->first == addr)
    return it->second;
  return std::nullopt;
}

std::optional<std::pair<std::string, uint64_t>>
BinaryImage::symbolContaining(uint64_t addr) const {
  if (byAddr.empty())
    return std::nullopt;
  // First symbol strictly above addr; step back to the nearest at/below.
  auto it = std::lower_bound(byAddr.begin(), byAddr.end(),
                             std::make_pair(addr + 1, std::string()));
  if (it == byAddr.begin())
    return std::nullopt;
  --it;
  // Stay within one segment, so an address is not labelled with an unrelated
  // earlier symbol across a gap.
  const Segment *s1 = segmentFor(it->first), *s2 = segmentFor(addr);
  if (!s2 || s1 != s2)
    return std::nullopt;
  return std::make_pair(it->second, addr - it->first);
}

} // namespace kraftwerk

bool kraftwerk::BinaryImage::isThumb(uint64_t addr) const {
  if (archKind != Arch::ARM)
    return false;
  if (thumbStarts.count(addr))
    return true;
  // PLT stubs are A32 (lld and bfd emit ARM PLT entries).
  if (const Segment *seg = segmentFor(addr))
    if (seg->name == ".plt")
      return false;
  auto known = codeModes.find(addr);
  if (known != codeModes.end())
    return known->second;
  // The mapping symbol in force at addr ($t / $a), if any.
  auto it = mapping.upper_bound(addr);
  if (it != mapping.begin()) {
    char k = std::prev(it)->second;
    if (k == 't' || k == 'a')
      return k == 't';
  }
  // The nearest function symbol at or before addr.
  auto f = std::upper_bound(funcs.begin(), funcs.end(), addr);
  if (f != funcs.begin())
    return thumbStarts.count(*std::prev(f)) != 0;
  return false;
}

//===--- C++ virtual function tables ------------------------------------===//

const std::vector<std::vector<uint64_t>> &kraftwerk::BinaryImage::vtableSlots() const {
  VtableCache &c = *vtables;
  std::call_once(c.once, [&] {
    const unsigned pb =
        pointerBytes(archKind);
    auto ptrAt = [&](uint64_t a) -> std::optional<uint64_t> {
      ArrayRef<uint8_t> b = bytesAt(a);
      if (b.size() < pb)
        return std::nullopt;
      uint64_t v = 0;
      for (unsigned k = 0; k < pb; ++k)
        v |= uint64_t(b[k]) << (8 * k);
      return v;
    };
    auto code = [&](uint64_t v) {
      if (archKind == Arch::ARM)
        v &= ~uint64_t(1);
      return v && isExecutable(v);
    };
    std::set<uint64_t> starts;
    // MSVC: the slot before a vftable points to its complete object
    // locator { signature 1 (x64), offset, cdOffset, type descriptor RVA,
    // class descriptor RVA, self RVA }.
    if (peFormat && pb == 8 && peBase) {
      for (const Segment &sg : segs) {
        if (sg.executable)
          continue;
        uint64_t a0 = (sg.addr + 7) & ~7ull;
        for (uint64_t a = a0; a + 16 <= sg.addr + sg.bytes.size(); a += 8) {
          auto col = ptrAt(a);
          if (!col || *col < peBase || isExecutable(*col))
            continue;
          ArrayRef<uint8_t> b = bytesAt(*col);
          if (b.size() < 24)
            continue;
          auto u32 = [&](unsigned o) {
            return uint32_t(b[o]) | uint32_t(b[o + 1]) << 8 |
                   uint32_t(b[o + 2]) << 16 | uint32_t(b[o + 3]) << 24;
          };
          if (u32(0) != 1 || u32(20) != uint32_t(*col - peBase))
            continue;
          if (auto f = ptrAt(a + 8); f && code(*f))
            starts.insert(a + 8);
        }
      }
      for (auto &[addr, name] : byAddr)
        if (llvm::StringRef(name).starts_with("??_7"))
          starts.insert(addr);
    }
    // Itanium: _ZTV symbols: offset to top, typeinfo, then the functions.
    if (!peFormat)
      for (auto &[addr, name] : byAddr)
        if (llvm::StringRef(name).starts_with("_ZTV"))
          starts.insert(addr + 2 * pb);
    for (uint64_t s : starts) {
      bool any = false;
      for (unsigned i = 0; i < 1024; ++i) {
        // Another table (or its locator) starts here.
        if (i && starts.count(s + i * pb))
          break;
        // A slot another module fills: a pure or an inherited function.
        if (importedSlotAt(s + i * pb))
          continue;
        auto f = ptrAt(s + i * pb);
        if (!f || !code(*f))
          break;
        if (c.slots.size() <= i)
          c.slots.resize(i + 1);
        c.slots[i].push_back(archKind == Arch::ARM ? (*f & ~uint64_t(1)) : *f);
        any = true;
      }
      c.tables += any;
    }
    for (auto &v : c.slots) {
      llvm::sort(v);
      v.erase(std::unique(v.begin(), v.end()), v.end());
    }
  });
  return c.slots;
}

unsigned kraftwerk::BinaryImage::vtableCount() const {
  vtableSlots();
  return vtables->tables;
}

//===----------------------------------------------------------------------===//
// Mach-O
//===----------------------------------------------------------------------===//

namespace {
/// Library names (the install name's last component) by two-level ordinal
/// (1-based, in LC_*_DYLIB order).
std::vector<std::string> machoLibraries(const MachOObjectFile &mo) {
  std::vector<std::string> libs;
  for (const auto &lc : mo.load_commands()) {
    switch (lc.C.cmd) {
    case MachO::LC_LOAD_DYLIB:
    case MachO::LC_LOAD_WEAK_DYLIB:
    case MachO::LC_REEXPORT_DYLIB:
    case MachO::LC_LAZY_LOAD_DYLIB:
    case MachO::LC_LOAD_UPWARD_DYLIB: {
      MachO::dylib_command d = mo.getDylibIDLoadCommand(lc);
      if (d.dylib.name >= d.cmdsize) { // hostile: name outside the command
        libs.push_back("?");
        break;
      }
      const char *p = lc.Ptr + d.dylib.name;
      StringRef path(p, strnlen(p, d.cmdsize - d.dylib.name));
      libs.push_back(llvm::sys::path::filename(path).str());
      break;
    }
    default:
      break;
    }
  }
  return libs;
}

/// "lib!name" for an import of `rawName` (with its leading underscore) from
/// library `ordinal`.
std::string machoImportName(const std::vector<std::string> &libs, int ordinal,
                            StringRef rawName) {
  StringRef n = rawName;
  if (n.size() > 1 && n[0] == '_')
    n = n.drop_front();
  if (ordinal >= 1 && unsigned(ordinal) <= libs.size())
    return libs[ordinal - 1] + "!" + n.str();
  return n.str(); // self, main executable, flat lookup
}
} // namespace

void kraftwerk::BinaryImage::addMachO(kraftwerk::BinaryImage &img,
                                      const MachOObjectFile &mo) {
  const bool is64 = mo.is64Bit();
  const unsigned ptrSize = is64 ? 8 : 4;
  // The image base: the segment mapping the start of the file (__TEXT).
  uint64_t base = 0;
  for (const auto &lc : mo.load_commands()) {
    if (lc.C.cmd == MachO::LC_SEGMENT_64) {
      auto sc = mo.getSegment64LoadCommand(lc);
      if (sc.fileoff == 0 && sc.filesize)
        base = sc.vmaddr;
    } else if (lc.C.cmd == MachO::LC_SEGMENT) {
      auto sc = mo.getSegmentLoadCommand(lc);
      if (sc.fileoff == 0 && sc.filesize)
        base = sc.vmaddr;
    }
  }
  // Segments dyld fixes up once and then protects (like ELF RELRO):
  // __DATA_CONST / __AUTH_CONST, or any segment flagged SG_READ_ONLY.
  for (const auto &lc : mo.load_commands()) {
    if (lc.C.cmd != MachO::LC_SEGMENT_64)
      continue;
    auto sc = mo.getSegment64LoadCommand(lc);
    StringRef name(sc.segname, strnlen(sc.segname, sizeof(sc.segname)));
    if (name == "__DATA_CONST" || name == "__AUTH_CONST" ||
        (sc.flags & 0x10 /* SG_READ_ONLY */))
      img.relro.push_back({sc.vmaddr, sc.vmaddr + sc.vmsize});
  }
  std::vector<std::string> libs = machoLibraries(mo);
  StringRef file = mo.getData();
  auto rd = [&](uint64_t off, unsigned n) -> uint64_t {
    uint64_t v = 0;
    if (off + n <= file.size())
      for (unsigned i = 0; i < n; ++i)
        v |= uint64_t(uint8_t(file[off + i])) << (8 * i);
    return v;
  };
  auto putPointer = [&](uint64_t at, uint64_t value) {
    uint8_t b[8];
    for (unsigned k = 0; k < 8; ++k)
      b[k] = uint8_t(value >> (8 * k));
    img.writeBytes(at, ArrayRef<uint8_t>(b, ptrSize));
  };

  // Function starts (LC_FUNCTION_STARTS, offsets from the base) and the
  // entry point (LC_MAIN); stripped binaries have nothing else.
  for (uint64_t off : mo.getFunctionStarts())
    if (img.isExecutable(base + off))
      img.funcs.push_back(base + off);
  for (const auto &lc : mo.load_commands()) {
    if (lc.C.cmd == MachO::LC_MAIN) {
      MachO::entry_point_command ep = mo.getEntryPointCommand(lc);
      img.entry = base + ep.entryoff;
      if (img.isExecutable(img.entry))
        img.funcs.push_back(img.entry);
      if (!img.symbolAt(img.entry) && !img.symbols.count("main")) {
        img.symbols["main"] = img.entry;
        img.byAddr.insert(std::lower_bound(img.byAddr.begin(), img.byAddr.end(),
                                           std::make_pair(img.entry, std::string())),
                          {img.entry, "main"});
      }
    }
    if (lc.C.cmd == MachO::LC_ENCRYPTION_INFO || lc.C.cmd == MachO::LC_ENCRYPTION_INFO_64) {
      uint32_t cryptid = lc.C.cmd == MachO::LC_ENCRYPTION_INFO_64
                             ? mo.getEncryptionInfoCommand64(lc).cryptid
                             : mo.getEncryptionInfoCommand(lc).cryptid;
      uint32_t cryptoff = lc.C.cmd == MachO::LC_ENCRYPTION_INFO_64
                              ? mo.getEncryptionInfoCommand64(lc).cryptoff
                              : mo.getEncryptionInfoCommand(lc).cryptoff;
      uint32_t cryptsize = lc.C.cmd == MachO::LC_ENCRYPTION_INFO_64
                               ? mo.getEncryptionInfoCommand64(lc).cryptsize
                               : mo.getEncryptionInfoCommand(lc).cryptsize;
      if (cryptid)
        img.notes.push_back(
            formatv("encrypted Mach-O (App Store FairPlay): file bytes {0:x}-{1:x} "
                    "are ciphertext, so code there does not disassemble; lift a "
                    "decrypted dump instead",
                    cryptoff, uint64_t(cryptoff) + cryptsize)
                .str());
    }
  }

  // Exports (the export trie; addresses are offsets from the base). Walked
  // here with bounds, a depth limit and a visited set: LLVM's
  // MachOObjectFile::exports() crashes on some corrupt tries.
  {
    ArrayRef<uint8_t> trie;
    for (const auto &lc : mo.load_commands()) {
      uint64_t off = 0, size = 0;
      if (lc.C.cmd == MachO::LC_DYLD_EXPORTS_TRIE) {
        auto ld = mo.getLinkeditDataLoadCommand(lc);
        off = ld.dataoff, size = ld.datasize;
      } else if (lc.C.cmd == MachO::LC_DYLD_INFO ||
                 lc.C.cmd == MachO::LC_DYLD_INFO_ONLY) {
        auto di = mo.getDyldInfoLoadCommand(lc);
        off = di.export_off, size = di.export_size;
      }
      if (size && off + size <= file.size() && off + size >= off)
        trie = ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(file.data()) + off, size);
    }
    auto uleb = [&](uint64_t &p, bool &ok) -> uint64_t {
      uint64_t v = 0;
      for (unsigned sh = 0; ok; sh += 7) {
        if (p >= trie.size() || sh > 63) {
          ok = false;
          return 0;
        }
        uint8_t b = trie[p++];
        v |= uint64_t(b & 0x7f) << sh;
        if (!(b & 0x80))
          break;
      }
      return v;
    };
    std::set<uint64_t> visited;
    std::function<void(uint64_t, std::string, unsigned)> walk =
        [&](uint64_t node, std::string prefix, unsigned depth) {
          if (depth > 128 || node >= trie.size() || !visited.insert(node).second ||
              img.exportList.size() > 1000000)
            return;
          bool ok = true;
          uint64_t p = node;
          uint64_t termSize = uleb(p, ok);
          if (!ok || p + termSize > trie.size())
            return;
          uint64_t children = p + termSize;
          if (termSize) {
            uint64_t q = p;
            uint64_t flags = uleb(q, ok);
            if (ok && !(flags & (MachO::EXPORT_SYMBOL_FLAGS_REEXPORT |
                                 MachO::EXPORT_SYMBOL_FLAGS_STUB_AND_RESOLVER)) &&
                (flags & MachO::EXPORT_SYMBOL_FLAGS_KIND_MASK) !=
                    MachO::EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE) {
              uint64_t addr = uleb(q, ok);
              StringRef n = prefix;
              if (ok && !n.empty()) {
                if (n.size() > 1 && n[0] == '_')
                  n = n.drop_front();
                img.exportList.push_back({n.str(), base + addr, 0, ""});
              }
            }
          }
          p = children;
          if (p >= trie.size())
            return;
          uint8_t count = trie[p++];
          for (unsigned c = 0; c < count; ++c) {
            size_t len = 0;
            while (p + len < trie.size() && trie[p + len])
              ++len;
            if (p + len >= trie.size())
              return;
            std::string edge(reinterpret_cast<const char *>(trie.data() + p), len);
            p += len + 1;
            bool ok2 = true;
            uint64_t child = uleb(p, ok2);
            if (!ok2)
              return;
            walk(child, prefix + edge, depth + 1);
          }
        };
    if (!trie.empty())
      walk(0, "", 0);
  }

  // Import pointer slots and stubs through the indirect symbol table:
  // __got / __la_symbol_ptr / __auth_got (pointers) and __stubs /
  // __auth_stubs (code; one entry per import).
  std::vector<std::pair<uint64_t, std::string>> stubs;
  MachO::dysymtab_command dys = mo.getDysymtabLoadCommand();
  if (dys.nindirectsyms) {
    for (const SectionRef &sec : mo.sections()) {
      DataRefImpl d = sec.getRawDataRefImpl();
      uint32_t flags, reserved1, reserved2;
      uint64_t addr, size;
      if (is64) {
        MachO::section_64 s64 = mo.getSection64(d);
        flags = s64.flags; reserved1 = s64.reserved1; reserved2 = s64.reserved2;
        addr = s64.addr; size = s64.size;
      } else {
        MachO::section s32 = mo.getSection(d);
        flags = s32.flags; reserved1 = s32.reserved1; reserved2 = s32.reserved2;
        addr = s32.addr; size = s32.size;
      }
      uint32_t type = flags & MachO::SECTION_TYPE;
      unsigned stride;
      bool isStub = type == MachO::S_SYMBOL_STUBS;
      if (isStub)
        stride = reserved2;
      else if (type == MachO::S_LAZY_SYMBOL_POINTERS ||
               type == MachO::S_NON_LAZY_SYMBOL_POINTERS ||
               type == MachO::S_LAZY_DYLIB_SYMBOL_POINTERS)
        stride = ptrSize;
      else
        continue;
      if (!stride)
        continue;
      for (uint64_t i = 0; i < size / stride; ++i) {
        if (reserved1 + i >= dys.nindirectsyms)
          break;
        uint32_t idx = mo.getIndirectSymbolTableEntry(dys, reserved1 + i);
        if (idx & (MachO::INDIRECT_SYMBOL_LOCAL | MachO::INDIRECT_SYMBOL_ABS))
          continue;
        // getSymbolByIndex aborts the process on a bad index (a hostile
        // indirect symbol table): check it first.
        if (idx >= mo.getSymtabLoadCommand().nsyms)
          continue;
        symbol_iterator sym = mo.getSymbolByIndex(idx);
        if (sym == mo.symbol_end())
          continue;
        auto name = sym->getName();
        if (!name) {
          consumeError(name.takeError());
          continue;
        }
        int ordinal = 0;
        DataRefImpl sd = sym->getRawDataRefImpl();
        uint16_t desc = is64 ? mo.getSymbol64TableEntry(sd).n_desc
                             : mo.getSymbolTableEntry(sd).n_desc;
        ordinal = MachO::GET_LIBRARY_ORDINAL(desc);
        Expected<uint32_t> sf = sym->getFlags();
        bool undefined = sf && (*sf & SymbolRef::SF_Undefined);
        if (!sf)
          consumeError(sf.takeError());
        if (!undefined)
          continue; // a local definition, not an import
        std::string imp = machoImportName(libs, ordinal, *name);
        uint64_t at = addr + i * stride;
        if (isStub)
          stubs.push_back({at, imp});
        else
          img.imports[at] = imp;
      }
    }
  }

  // Chained fixups (macOS 12 / iOS 15 and later): rebased pointers get
  // their target written back, bound slots become imports. The formats
  // userland binaries use: DYLD_CHAINED_PTR_64(_OFFSET) and the arm64e
  // formats (ARM64E, ARM64E_USERLAND, ARM64E_USERLAND24).
  for (const auto &lc : mo.load_commands()) {
    if (lc.C.cmd != MachO::LC_DYLD_CHAINED_FIXUPS)
      continue;
    MachO::linkedit_data_command ld = mo.getLinkeditDataLoadCommand(lc);
    uint64_t h = ld.dataoff;
    // Every count and offset below comes from the file: bounded by the
    // fixup data (a hostile file must not make this loop or allocate
    // without end).
    uint64_t dataSize = ld.datasize;
    if (h + dataSize > file.size())
      continue;
    uint32_t startsOff = rd(h + 4, 4), importsOff = rd(h + 8, 4),
             symbolsOff = rd(h + 12, 4), importsCount = rd(h + 16, 4),
             importsFormat = rd(h + 20, 4);
    {
      uint64_t entry = importsFormat == 1 ? 4 : importsFormat == 2 ? 8 : 16;
      if (importsOff > dataSize || importsCount > (dataSize - importsOff) / entry)
        importsCount = 0;
    }
    // The import table: ordinal -> name.
    std::vector<std::string> targets;
    for (uint32_t i = 0; i < importsCount; ++i) {
      int libOrdinal;
      uint64_t nameOff;
      if (importsFormat == 1 || importsFormat == 2) { // IMPORT, IMPORT_ADDEND
        uint32_t w = rd(h + importsOff + i * (importsFormat == 1 ? 4 : 8), 4);
        libOrdinal = int8_t(w & 0xff);
        nameOff = w >> 9;
      } else if (importsFormat == 3) { // IMPORT_ADDEND64
        uint64_t w = rd(h + importsOff + i * 16, 8);
        libOrdinal = int16_t(w & 0xffff);
        nameOff = w >> 32;
      } else {
        break;
      }
      uint64_t p = h + symbolsOff + nameOff;
      StringRef nm = p < file.size() ? StringRef(file.data() + p, strnlen(file.data() + p, file.size() - p)) : StringRef();
      targets.push_back(machoImportName(libs, libOrdinal, nm));
    }
    uint32_t segCount = rd(h + startsOff, 4);
    if (startsOff > dataSize || segCount > (dataSize - startsOff) / 4)
      segCount = 0;
    for (uint32_t si = 0; si < segCount; ++si) {
      uint32_t segInfo = rd(h + startsOff + 4 + 4 * si, 4);
      if (!segInfo)
        continue;
      uint64_t sseg = h + startsOff + segInfo;
      uint16_t pageSize = rd(sseg + 4, 2), format = rd(sseg + 6, 2);
      uint64_t segOffset = rd(sseg + 8, 8);
      uint16_t pageCount = rd(sseg + 20, 2);
      if (sseg + 22 + 2 * uint64_t(pageCount) > h + dataSize || !pageSize)
        continue;
      bool arm64e = format == 1 || format == 9 || format == 12;
      bool offsetTargets = format == 6 || format == 9 || format == 12;
      if (!(format == 2 || format == 6 || arm64e))
        continue; // kernel / firmware / 32-bit formats: not userland 64-bit
      unsigned stride = arm64e ? 8 : 4;
      for (uint16_t pi = 0; pi < pageCount; ++pi) {
        uint16_t start = rd(sseg + 22 + 2 * pi, 2);
        if (start == 0xffff) // DYLD_CHAINED_PTR_START_NONE
          continue;
        uint64_t at = base + segOffset + uint64_t(pi) * pageSize + start;
        // A chain stays in its page: at most pageSize / stride links.
        for (unsigned guard = 0; guard <= pageSize / stride; ++guard) {
          ArrayRef<uint8_t> raw = img.bytesAt(at);
          if (raw.size() < 8)
            break;
          uint64_t v = 0;
          for (unsigned k = 0; k < 8; ++k)
            v |= uint64_t(raw[k]) << (8 * k);
          uint64_t next;
          if (arm64e) {
            bool auth = v >> 63, bind = (v >> 62) & 1;
            next = (v >> 51) & 0x7ff;
            if (bind) {
              uint32_t ord = format == 12 ? (v & 0xffffff) : (v & 0xffff);
              if (ord < targets.size())
                img.imports[at] = targets[ord];
              putPointer(at, 0);
            } else if (auth) {
              putPointer(at, base + (v & 0xffffffff));
            } else {
              uint64_t target = v & 0x7ffffffffffull, high8 = (v >> 43) & 0xff;
              putPointer(at, (offsetTargets ? base + target : target) | (high8 << 56));
            }
          } else {
            bool bind = v >> 63;
            next = (v >> 51) & 0xfff;
            if (bind) {
              uint32_t ord = v & 0xffffff;
              if (ord < targets.size())
                img.imports[at] = targets[ord];
              putPointer(at, 0);
            } else {
              uint64_t target = v & 0xfffffffffull, high8 = (v >> 36) & 0xff;
              putPointer(at, (offsetTargets ? base + target : target) | (high8 << 56));
            }
          }
          if (!next)
            break;
          at += next * stride;
        }
      }
    }
  }

  // Older binaries: bind opcodes (LC_DYLD_INFO). Their rebased pointers are
  // already absolute in the file.
  {
    Error err = Error::success();
    auto addBinds = [&](auto range) {
      for (const MachOBindEntry &b : range)
        img.imports.try_emplace(b.address(),
                                machoImportName(libs, b.ordinal(), b.symbolName()));
    };
    MachOObjectFile &m = const_cast<MachOObjectFile &>(mo);
    addBinds(m.bindTable(err));
    consumeError(std::move(err));
    err = Error::success();
    addBinds(m.lazyBindTable(err));
    consumeError(std::move(err));
    err = Error::success();
    addBinds(m.weakBindTable(err));
    consumeError(std::move(err));
  }

  llvm::sort(img.funcs);
  img.funcs.erase(std::unique(img.funcs.begin(), img.funcs.end()), img.funcs.end());
  for (const auto &[a, imp] : stubs)
    img.nameThunk(a, imp);
}
