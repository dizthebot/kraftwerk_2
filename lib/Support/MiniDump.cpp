//===- MiniDump.cpp - Windows minidump (.dmp) memory reader ---------------===//
//
// The format: MINIDUMP_HEADER, a directory of streams; the memory comes
// from Memory64ListStream (full dumps: one block of data, descriptors in
// order) or MemoryListStream (small dumps: a location per range). Every
// offset and size is checked against the file.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Support/MiniDump.h"

#include "llvm/Support/ConvertUTF.h"

#include <algorithm>

using namespace kraftwerk;
using llvm::ArrayRef;

namespace {

enum StreamType : uint32_t {
  ThreadListStream = 3,
  ModuleListStream = 4,
  MemoryListStream = 5,
  SystemInfoStream = 7,
  Memory64ListStream = 9,
  MemoryInfoListStream = 16,
};

/// Little-endian reads, bounds-checked against the file.
struct Reader {
  ArrayRef<uint8_t> data;
  bool ok = true;
  template <typename T> T get(uint64_t off) {
    if (off > data.size() || data.size() - off < sizeof(T)) {
      ok = false;
      return T();
    }
    T v = 0;
    for (unsigned k = 0; k < sizeof(T); ++k)
      v |= T(data[off + k]) << (8 * k);
    return v;
  }
  uint16_t u16(uint64_t off) { return get<uint16_t>(off); }
  uint32_t u32(uint64_t off) { return get<uint32_t>(off); }
  uint64_t u64(uint64_t off) { return get<uint64_t>(off); }
  bool has(uint64_t off, uint64_t size) const {
    return off <= data.size() && data.size() - off >= size;
  }
};

} // namespace

bool MiniDump::Region::readable() const {
  uint32_t p = protect & 0xff;
  return state == kMemCommit && p && p != 0x01; // not PAGE_NOACCESS
}
bool MiniDump::Region::writable() const {
  uint32_t p = protect & 0xff;
  // PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE_READWRITE, ..._WRITECOPY
  return p == 0x04 || p == 0x08 || p == 0x40 || p == 0x80;
}
bool MiniDump::Region::executable() const {
  uint32_t p = protect & 0xff;
  return p == 0x10 || p == 0x20 || p == 0x40 || p == 0x80;
}

llvm::StringRef MiniDump::Module::name() const {
  llvm::StringRef p = path;
  size_t slash = p.find_last_of("\\/");
  return slash == llvm::StringRef::npos ? p : p.drop_front(slash + 1);
}

bool MiniDump::isMiniDump(ArrayRef<uint8_t> b) {
  return b.size() >= 32 && b[0] == 'M' && b[1] == 'D' && b[2] == 'M' && b[3] == 'P';
}

llvm::Expected<std::unique_ptr<MiniDump>> MiniDump::open(llvm::StringRef path) {
  // Mapped (not read) whatever the size; never written.
  auto buf = llvm::MemoryBuffer::getFile(path, /*IsText=*/false,
                                         /*RequiresNullTerminator=*/false);
  if (!buf)
    return llvm::createStringError(buf.getError(), "cannot open %s", path.str().c_str());
  std::unique_ptr<MiniDump> d(new MiniDump());
  d->filePath = path.str();
  d->file = std::move(*buf);
  Reader r{ArrayRef<uint8_t>(reinterpret_cast<const uint8_t *>(d->file->getBufferStart()),
                             d->file->getBufferSize())};
  if (!isMiniDump(r.data))
    return llvm::createStringError(std::errc::invalid_argument,
                                   "%s is not a Windows minidump (no MDMP header)",
                                   path.str().c_str());
  uint32_t nStreams = r.u32(8), dirRva = r.u32(12);
  if (!r.has(dirRva, uint64_t(nStreams) * 12))
    return llvm::createStringError(std::errc::invalid_argument,
                                   "minidump: the stream directory lies outside the file");
  std::vector<Range> raw;
  for (uint32_t s = 0; s < nStreams; ++s) {
    uint64_t e = dirRva + uint64_t(s) * 12;
    uint32_t type = r.u32(e), size = r.u32(e + 4), rva = r.u32(e + 8);
    if (!r.has(rva, size))
      continue; // a damaged stream: the others still count
    switch (type) {
    case SystemInfoStream:
      switch (r.u16(rva)) {
      case 0: d->archKind = Arch::X86; break;
      case 9: d->archKind = Arch::X86_64; break;
      case 12: d->archKind = Arch::ARM64; break;
      default: break;
      }
      break;
    case Memory64ListStream: {
      uint64_t n = r.u64(rva), dataOff = r.u64(rva + 8);
      if (n > (size - std::min<uint64_t>(size, 16)) / 16)
        n = (size - std::min<uint64_t>(size, 16)) / 16;
      for (uint64_t k = 0; k < n; ++k) {
        uint64_t start = r.u64(rva + 16 + k * 16), len = r.u64(rva + 24 + k * 16);
        if (!r.has(dataOff, len))
          break; // truncated dump: what is there counts
        raw.push_back({start, len, dataOff});
        dataOff += len;
      }
      break;
    }
    case MemoryListStream: {
      uint32_t n = r.u32(rva);
      for (uint32_t k = 0; k < n && r.has(rva + 4 + uint64_t(k) * 16, 16); ++k) {
        uint64_t e2 = rva + 4 + uint64_t(k) * 16;
        uint64_t start = r.u64(e2);
        uint32_t len = r.u32(e2 + 8), at = r.u32(e2 + 12);
        if (r.has(at, len))
          raw.push_back({start, len, at});
      }
      break;
    }
    case MemoryInfoListStream: {
      uint32_t head = r.u32(rva), entry = r.u32(rva + 4);
      uint64_t n = r.u64(rva + 8);
      if (entry < 48)
        break;
      for (uint64_t k = 0; k < n && r.has(rva + head + k * entry, 48); ++k) {
        uint64_t e2 = rva + head + k * entry;
        Region g;
        g.addr = r.u64(e2);
        g.allocationBase = r.u64(e2 + 8);
        g.size = r.u64(e2 + 24);
        g.state = r.u32(e2 + 32);
        g.protect = r.u32(e2 + 36);
        g.type = r.u32(e2 + 40);
        d->regionList.push_back(g);
      }
      break;
    }
    case ModuleListStream: {
      uint32_t n = r.u32(rva);
      for (uint32_t k = 0; k < n && r.has(rva + 4 + uint64_t(k) * 108, 108); ++k) {
        uint64_t e2 = rva + 4 + uint64_t(k) * 108;
        Module m;
        m.base = r.u64(e2);
        m.size = r.u32(e2 + 8);
        m.checksum = r.u32(e2 + 12);
        m.timeDateStamp = r.u32(e2 + 16);
        uint32_t nameRva = r.u32(e2 + 20);
        uint32_t len = r.u32(nameRva); // bytes of UTF-16
        if (r.has(nameRva + 4, len) && len % 2 == 0) {
          ArrayRef<uint8_t> w8 = r.data.slice(nameRva + 4, len);
          ArrayRef<char> w(reinterpret_cast<const char *>(w8.data()), w8.size());
          if (!llvm::convertUTF16ToUTF8String(w, m.path))
            m.path.clear();
        }
        d->moduleList.push_back(std::move(m));
      }
      break;
    }
    case ThreadListStream: {
      uint32_t n = r.u32(rva);
      for (uint32_t k = 0; k < n && r.has(rva + 4 + uint64_t(k) * 48, 48); ++k) {
        uint64_t e2 = rva + 4 + uint64_t(k) * 48;
        Thread t;
        t.id = r.u32(e2);
        t.teb = r.u64(e2 + 16);
        uint32_t ctxSize = r.u32(e2 + 40), ctxRva = r.u32(e2 + 44);
        // x64 CONTEXT: Rsp at 0x98, Rip at 0xF8 (1232 bytes).
        if (ctxSize >= 0x100 && r.has(ctxRva, ctxSize)) {
          t.rsp = r.u64(ctxRva + 0x98);
          t.rip = r.u64(ctxRva + 0xF8);
        }
        d->threadList.push_back(t);
      }
      break;
    }
    default:
      break;
    }
  }
  // Sorted; ranges adjacent in memory and in the file become one (a full
  // dump's are, region after region), so a read rarely spans two.
  std::sort(raw.begin(), raw.end(), [](const Range &a, const Range &b) { return a.addr < b.addr; });
  for (const Range &g : raw) {
    if (!g.size)
      continue;
    if (!d->rangeList.empty()) {
      Range &last = d->rangeList.back();
      if (g.addr < last.addr + last.size)
        continue; // overlapping (a damaged list): the first wins
      if (g.addr == last.addr + last.size && g.fileOffset == last.fileOffset + last.size) {
        last.size += g.size;
        continue;
      }
    }
    d->rangeList.push_back(g);
  }
  std::sort(d->regionList.begin(), d->regionList.end(),
            [](const Region &a, const Region &b) { return a.addr < b.addr; });
  if (d->rangeList.empty())
    return llvm::createStringError(std::errc::invalid_argument,
                                   "minidump %s holds no memory (no memory list stream)",
                                   path.str().c_str());
  return d;
}

ArrayRef<uint8_t> MiniDump::bytesAt(uint64_t addr) const {
  auto it = std::upper_bound(rangeList.begin(), rangeList.end(), addr,
                             [](uint64_t a, const Range &g) { return a < g.addr; });
  if (it == rangeList.begin())
    return {};
  --it;
  if (addr - it->addr >= it->size)
    return {};
  auto *base = reinterpret_cast<const uint8_t *>(file->getBufferStart());
  return ArrayRef<uint8_t>(base + it->fileOffset + (addr - it->addr), it->size - (addr - it->addr));
}

ArrayRef<uint8_t> MiniDump::bytes(uint64_t addr, size_t size) const {
  ArrayRef<uint8_t> b = bytesAt(addr);
  return b.size() >= size ? b.take_front(size) : ArrayRef<uint8_t>();
}

const MiniDump::Region *MiniDump::regionFor(uint64_t addr) const {
  auto it = std::upper_bound(regionList.begin(), regionList.end(), addr,
                             [](uint64_t a, const Region &g) { return a < g.addr; });
  if (it == regionList.begin())
    return nullptr;
  --it;
  return addr - it->addr < it->size ? &*it : nullptr;
}

const MiniDump::Module *MiniDump::moduleFor(uint64_t addr) const {
  for (const Module &m : moduleList)
    if (addr >= m.base && addr - m.base < m.size)
      return &m;
  return nullptr;
}

const MiniDump::Module *MiniDump::mainModule() const {
  for (const Module &m : moduleList)
    if (m.name().ends_with_insensitive(".exe"))
      return &m;
  return moduleList.empty() ? nullptr : &moduleList.front();
}

uint64_t MiniDump::memoryBytes() const {
  uint64_t n = 0;
  for (const Range &g : rangeList)
    n += g.size;
  return n;
}
