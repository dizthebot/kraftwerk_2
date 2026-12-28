//===- CallSites.cpp - Arguments seen at the calls of a function ----------===//

#include "kraftwerk/Service/CallSites.h"

#include "kraftwerk/Target/AArch64/Decoder.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/MC/MCInstrDesc.h"
#include "llvm/Support/Endian.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <map>
#include <mutex>
#include <vector>

using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

/// Direct calls and jumps of an image by target, and what was counted so far.
struct CallSites {
  std::vector<std::pair<uint64_t, uint64_t>> sites; // (target, address), sorted
  std::mutex mu;
  std::map<uint64_t, SiteArguments> byAddress;
  std::map<std::string, SiteArguments> byImport;
  std::map<uint64_t, bool> raxRead;
};

constexpr unsigned kMaxSites = 48;     // looked at per function
constexpr unsigned kMaxBefore = 24;    // instructions before a call
constexpr uint64_t kMaxCode = 512ull << 20;

/// Argument registers with a value nothing has read yet: bit i for the i-th
/// integer register, bit 8 + i for the i-th vector register, bit 31 for rax.
struct Pending {
  static constexpr uint32_t kRax = 1u << 31;
  uint32_t set = 0;
  bool alCount = false; // rax holds a constant up to 8
  void clear() { *this = {}; }
};

int x86IntArg(ZydisRegister r) {
  switch (ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r)) {
  case ZYDIS_REGISTER_RDI: return 0;
  case ZYDIS_REGISTER_RSI: return 1;
  case ZYDIS_REGISTER_RDX: return 2;
  case ZYDIS_REGISTER_RCX: return 3;
  case ZYDIS_REGISTER_R8: return 4;
  case ZYDIS_REGISTER_R9: return 5;
  default: return -1;
  }
}

uint32_t x86Bit(ZydisRegister r) {
  if (r == ZYDIS_REGISTER_NONE)
    return 0;
  if (int i = x86IntArg(r); i >= 0)
    return 1u << i;
  ZydisRegister full = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
  if (full == ZYDIS_REGISTER_RAX)
    return Pending::kRax;
  if (full >= ZYDIS_REGISTER_ZMM0 && full <= ZYDIS_REGISTER_ZMM7)
    return 1u << (8 + (full - ZYDIS_REGISTER_ZMM0));
  return 0;
}

/// Runs over [from, site); false unless an instruction starts at `site`.
bool x86Before(const BinaryImage &image, const ZydisDecoder &dec, uint64_t from, uint64_t site,
               Pending &p) {
  llvm::ArrayRef<uint8_t> bytes = image.bytesAt(from);
  if (bytes.size() < site - from)
    return false;
  uint64_t a = from;
  while (a < site) {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    llvm::ArrayRef<uint8_t> b = bytes.drop_front(a - from);
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, b.data(), b.size(), &in, ops)))
      return false;
    a += in.length;
    // Other code may run before or after it: what was set may be read there.
    if (in.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE || in.meta.category == ZYDIS_CATEGORY_RET ||
        in.meta.category == ZYDIS_CATEGORY_INTERRUPT ||
        in.meta.category == ZYDIS_CATEGORY_SYSCALL) {
      p.clear();
      continue;
    }
    if (in.mnemonic == ZYDIS_MNEMONIC_NOP || in.mnemonic == ZYDIS_MNEMONIC_ENDBR64)
      continue;
    const bool selfZero =
        (in.mnemonic == ZYDIS_MNEMONIC_XOR || in.mnemonic == ZYDIS_MNEMONIC_XORPS ||
         in.mnemonic == ZYDIS_MNEMONIC_PXOR || in.mnemonic == ZYDIS_MNEMONIC_XORPD) &&
        in.operand_count_visible == 2 && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[0].reg.value == ops[1].reg.value;
    uint32_t reads = 0, writes = 0;
    unsigned written = 0;
    bool stores = false;
    for (unsigned i = 0; i < in.operand_count; ++i) {
      const ZydisDecodedOperand &o = ops[i];
      const bool w = o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE;
      if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        reads |= x86Bit(o.mem.base) | x86Bit(o.mem.index);
        stores |= w;
      } else if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        uint32_t bit = x86Bit(o.reg.value);
        if ((o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) && !selfZero)
          reads |= bit;
        if (w) {
          ++written;
          // Written on the side (cdq, div, mul, rep movs): no argument.
          if (o.visibility != ZYDIS_OPERAND_VISIBILITY_HIDDEN)
            writes |= bit;
          else
            p.set &= ~bit;
        }
      }
    }
    // `pop` to move the stack, an exchange, an atomic operation's old value.
    if (in.mnemonic == ZYDIS_MNEMONIC_POP || in.mnemonic == ZYDIS_MNEMONIC_XCHG || stores) {
      p.set &= ~(reads | writes);
      continue;
    }
    p.set = (p.set & ~reads) | writes;
    if (writes & Pending::kRax)
      p.alCount = selfZero || (in.mnemonic == ZYDIS_MNEMONIC_MOV &&
                               ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[1].imm.value.u <= 8);
  }
  return a == site;
}

bool x86Site(const BinaryImage &image, uint64_t site, Pending &out) {
  static thread_local ZydisDecoder dec;
  static thread_local bool ready = false;
  if (!ready) {
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ready = true;
  }
  // Decoding from a wrong start soon falls in step with the real
  // instructions: the furthest start that arrives at the call.
  for (unsigned back = 80; back > 0; --back) {
    if (site < back || !image.isExecutable(site - back))
      continue;
    Pending p;
    if (x86Before(image, dec, site - back, site, p)) {
      out = p;
      return true;
    }
  }
  return true; // the call is the first instruction
}

/// Whether the straight-line code from `a` reads rax before it is set.
bool x86ReadsRax(const BinaryImage &image, uint64_t a) {
  ZydisDecoder dec;
  ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  for (unsigned k = 0; k < kMaxBefore; ++k) {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    llvm::ArrayRef<uint8_t> b = image.bytesAt(a);
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&dec, b.data(), b.size(), &in, ops)) ||
        in.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE || in.meta.category == ZYDIS_CATEGORY_RET)
      return false;
    a += in.length;
    bool reads = false, writes = false;
    for (unsigned i = 0; i < in.operand_count; ++i) {
      const ZydisDecodedOperand &o = ops[i];
      if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        reads |= ((x86Bit(o.mem.base) | x86Bit(o.mem.index)) & Pending::kRax) != 0;
      } else if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && x86Bit(o.reg.value) == Pending::kRax) {
        reads |= (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) != 0;
        writes |= (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) != 0;
      }
    }
    // xor eax, eax reads nothing.
    if (writes && (in.mnemonic == ZYDIS_MNEMONIC_XOR || in.mnemonic == ZYDIS_MNEMONIC_SUB) &&
        ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[0].reg.value == ops[1].reg.value)
      return false;
    if (reads || writes)
      return reads;
  }
  return false;
}

bool a64Site(const BinaryImage &image, uint64_t site, Pending &p) {
  using RegRef = a64::RegRef;
  a64::Decoder &dec = a64::Decoder::get();
  uint64_t from = site - 4 * kMaxBefore;
  while (from < site && !image.isExecutable(from))
    from += 4;
  for (uint64_t a = from; a < site; a += 4) {
    llvm::MCInst mi;
    llvm::ArrayRef<uint8_t> bytes = image.bytesAt(a);
    if (bytes.size() < 4 || !dec.decode(bytes, a, mi)) {
      p.clear(); // a literal pool
      continue;
    }
    const llvm::MCInstrDesc &d = dec.desc(mi.getOpcode());
    if (d.isBranch() || d.isCall() || d.isReturn() || d.isTerminator() ||
        dec.opcodeName(mi.getOpcode()) == "SVC") {
      p.clear();
      continue;
    }
    auto bits = [&](unsigned reg) {
      RegRef r = dec.reg(reg);
      auto one = [](unsigned i, unsigned base) { return i < 8 ? 1u << (base + i) : 0u; };
      switch (r.kind) {
      case RegRef::X:
      case RegRef::W: return one(r.idx, 0);
      case RegRef::XPair:
      case RegRef::WPair: return one(r.idx, 0) | one(r.idx + 1, 0);
      case RegRef::V: return one(r.idx, 8);
      case RegRef::VTuple: {
        uint32_t m = 0;
        for (unsigned k = 0; k < r.count; ++k)
          m |= one((r.idx + k) % 32, 8);
        return m;
      }
      default: return 0u;
      }
    };
    uint32_t reads = 0, writes = 0;
    for (unsigned i = 0; i < mi.getNumOperands(); ++i) {
      const llvm::MCOperand &o = mi.getOperand(i);
      if (o.isReg() && o.getReg())
        (i < d.getNumDefs() ? writes : reads) |= bits(o.getReg());
    }
    // An address written back, an atomic's old value.
    if (d.mayStore())
      p.set &= ~(reads | writes);
    else
      p.set = (p.set & ~reads) | writes;
  }
  // The register a blr goes through is no argument.
  if (llvm::ArrayRef<uint8_t> w = image.bytesAt(site); w.size() >= 4)
    if (const uint32_t v = llvm::support::endian::read32le(w.data());
        (v & 0xffdffc1f) == 0xd61f0000 && (v >> 5 & 31) < 8)
      p.set &= ~(1u << (v >> 5 & 31));
  return true;
}

std::shared_ptr<CallSites> findSites(const BinaryImage &image) {
    auto out = std::make_shared<CallSites>();
    CallSites &c = *out;
    using llvm::support::endian::read32le;
    const bool a64 = image.arch() == BinaryImage::Arch::AArch64;
    uint64_t total = 0;
    for (const BinaryImage::Segment &sg : image.segments())
      total += sg.executable ? sg.bytes.size() : 0;
    if (total > kMaxCode)
      return out;
    for (const BinaryImage::Segment &sg : image.segments()) {
      if (!sg.executable)
        continue;
      const uint8_t *b = sg.bytes.data();
      const size_t n = sg.bytes.size();
      if (a64) {
        for (size_t i = (4 - sg.addr % 4) % 4; i + 4 <= n; i += 4) {
          uint32_t w = read32le(b + i);
          if ((w & 0xffdffc1f) == 0xd61f0000) { // br, blr
            if (auto slot = a64::callSlot(image, sg.addr + i)) {
              auto own = image.pltSlotTarget(*slot);
              c.sites.push_back({own ? *own : *slot, sg.addr + i});
            }
            continue;
          }
          if ((w & 0x7c000000) != 0x14000000) // b, bl
            continue;
          int64_t off = llvm::SignExtend64<28>(uint64_t(w & 0x3ffffff) << 2);
          c.sites.push_back({sg.addr + i + off, sg.addr + i});
        }
        continue;
      }
      for (size_t i = 0; i + 5 <= n; ++i) {
        if (b[i] == 0xe8 || b[i] == 0xe9) {
          uint64_t t = sg.addr + i + 5 + int64_t(int32_t(read32le(b + i + 1)));
          if (image.isExecutable(t))
            c.sites.push_back({t, sg.addr + i});
        } else if (b[i] == 0xff && (b[i + 1] == 0x15 || b[i + 1] == 0x25) && i + 6 <= n) {
          // call/jmp [rip + slot]
          uint64_t t = sg.addr + i + 6 + int64_t(int32_t(read32le(b + i + 2)));
          if (image.importAt(t))
            c.sites.push_back({t, sg.addr + i});
          else if (auto own = image.pltSlotTarget(t)) // (-fno-plt)
            c.sites.push_back({*own, sg.addr + i});
        }
      }
    }
    llvm::sort(c.sites);
    return out;
}

CallSites &sitesOf(const BinaryImage &image) {
  return *image.analysis<CallSites>([&] { return findSites(image); });
}

SiteArguments count(const BinaryImage &image, llvm::ArrayRef<uint64_t> targets) {
  const bool a64 = image.arch() == BinaryImage::Arch::AArch64;
  const auto &sites = sitesOf(image).sites;
  std::vector<uint64_t> at;
  for (uint64_t t : targets)
    for (auto it = std::lower_bound(sites.begin(), sites.end(), std::make_pair(t, uint64_t(0)));
         it != sites.end() && it->first == t; ++it)
      at.push_back(it->second);
  // Spread over all of them.
  const size_t step = std::max<size_t>(1, (at.size() + kMaxSites - 1) / kMaxSites);
  std::vector<unsigned> ints, fps;
  unsigned al = 0, calls = 0;
  for (size_t i = 0; i < at.size(); i += step) {
    Pending p;
    if (!(a64 ? a64Site(image, at[i], p) : x86Site(image, at[i], p)))
      continue;
    ++calls;
    uint32_t ip = p.set & 0xff, fp = p.set >> 8 & 0xff;
    if (!ip && !fp)
      continue;
    ints.push_back(ip ? 32 - llvm::countl_zero(ip) : 0);
    fps.push_back(fp ? 32 - llvm::countl_zero(fp) : 0);
    al += !a64 && (p.set & Pending::kRax) && p.alCount;
  }
  SiteArguments out;
  out.calls = calls;
  if (ints.empty() || 2 * al > ints.size())
    return out; // (al: the vector registers of a variadic call)
  llvm::sort(ints, std::greater<>());
  llvm::sort(fps, std::greater<>());
  // One of many alone may be no call at all (the bytes of another
  // instruction).
  const size_t pick = ints.size() >= 4 ? 1 : 0;
  out.sites = unsigned(ints.size());
  out.intArgs = ints[pick];
  out.fpArgs = fps[pick];
  return out;
}

bool covered(const BinaryImage &image, x86::Convention conv) {
  return (image.arch() == BinaryImage::Arch::X86_64 && conv == x86::Convention::SysV) ||
         (image.arch() == BinaryImage::Arch::AArch64 && conv == x86::Convention::AAPCS64);
}

} // namespace

SiteArguments service::argumentsSetAt(const BinaryImage &image, uint64_t site,
                                      x86::Convention conv) {
  SiteArguments out;
  Pending p;
  if (!covered(image, conv) || !image.isExecutable(site) ||
      !(image.arch() == BinaryImage::Arch::AArch64 ? a64Site(image, site, p)
                                                   : x86Site(image, site, p)))
    return out;
  const uint32_t ip = p.set & 0xff, fp = p.set >> 8 & 0xff;
  out.sites = ip || fp;
  out.intArgs = ip ? 32 - llvm::countl_zero(ip) : 0;
  out.fpArgs = fp ? 32 - llvm::countl_zero(fp) : 0;
  return out;
}

SiteArguments service::callSiteArguments(const BinaryImage &image, uint64_t addr,
                                         x86::Convention conv) {
  if (!covered(image, conv))
    return {};
  if (auto t = image.importThunks().find(addr); t != image.importThunks().end())
    return importSiteArguments(image, t->second, conv);
  CallSites &c = sitesOf(image);
  {
    std::lock_guard<std::mutex> g(c.mu);
    if (auto it = c.byAddress.find(addr); it != c.byAddress.end())
      return it->second;
  }
  // (Calls through PLT entries of the function as well.)
  std::vector<uint64_t> targets{addr};
  for (auto &[plt, fn] : image.pltAliasMap())
    if (fn == addr && plt != addr)
      targets.push_back(plt);
  SiteArguments r = count(image, targets);
  std::lock_guard<std::mutex> g(c.mu);
  return c.byAddress[addr] = r;
}

bool service::callersReadRax(const BinaryImage &image, uint64_t addr, x86::Convention conv) {
  if (image.arch() != BinaryImage::Arch::X86_64 || conv != x86::Convention::SysV)
    return false;
  CallSites &c = sitesOf(image);
  {
    std::lock_guard<std::mutex> g(c.mu);
    if (auto it = c.raxRead.find(addr); it != c.raxRead.end())
      return it->second;
  }
  std::vector<uint64_t> targets{addr};
  for (auto &[plt, fn] : image.pltAliasMap())
    if (fn == addr && plt != addr)
      targets.push_back(plt);
  unsigned looked = 0, reads = 0;
  for (uint64_t t : targets)
    for (auto it = std::lower_bound(c.sites.begin(), c.sites.end(), std::make_pair(t, uint64_t(0)));
         it != c.sites.end() && it->first == t && looked < kMaxSites; ++it) {
      llvm::ArrayRef<uint8_t> b = image.bytesAt(it->second);
      if (b.empty() || b[0] != 0xe8)
        continue;
      ++looked;
      reads += x86ReadsRax(image, it->second + 5);
    }
  // (One of many may be no call at all.)
  const bool r = reads > (looked >= 4 ? 1u : 0u);
  std::lock_guard<std::mutex> g(c.mu);
  return c.raxRead[addr] = r;
}

SiteArguments service::importSiteArguments(const BinaryImage &image, const std::string &import,
                                           x86::Convention conv) {
  if (!covered(image, conv))
    return {};
  CallSites &c = sitesOf(image);
  {
    std::lock_guard<std::mutex> g(c.mu);
    if (auto it = c.byImport.find(import); it != c.byImport.end())
      return it->second;
  }
  std::vector<uint64_t> targets;
  for (auto &[plt, name] : image.importThunks())
    if (name == import)
      targets.push_back(plt);
  for (auto &[slot, name] : image.importSlots())
    if (name == import)
      targets.push_back(slot);
  SiteArguments r = count(image, targets);
  std::lock_guard<std::mutex> g(c.mu);
  return c.byImport[import] = r;
}
