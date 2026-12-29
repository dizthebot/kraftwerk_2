//===- FunctionDiscovery.cpp - Function starts and extents ---------------===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// See FunctionDiscovery.h for the algorithm.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/FunctionDiscovery.h"

#include "kraftwerk/Target/Common/Lifter.h"
#include "llvm/ADT/StringRef.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <thread>
#include <unordered_map>
#include <unordered_set>

using namespace kraftwerk;
using namespace kraftwerk::service;
using llvm::StringRef;

const char *service::functionSourceName(FunctionSource s) {
  switch (s) {
  case FunctionSource::Seed: return "seed";
  case FunctionSource::EhFrame: return "eh_frame";
  case FunctionSource::Guard: return "guard";
  case FunctionSource::Call: return "call";
  case FunctionSource::Pointer: return "pointer";
  case FunctionSource::Prologue: return "prologue";
  case FunctionSource::Jump: return "jump";
  }
  return "seed";
}

bool service::isNoReturnName(StringRef name) {
  return common::isNoReturnImport(name);
}

//===----------------------------------------------------------------------===//
// .eh_frame
//===----------------------------------------------------------------------===//

namespace {

struct Reader {
  const uint8_t *p, *end;
  uint64_t addr; // address of *p
  bool ok = true;
  uint64_t take(unsigned n) {
    if (end - p < ptrdiff_t(n)) {
      ok = false;
      p = end;
      return 0;
    }
    uint64_t v = 0;
    for (unsigned i = 0; i < n; ++i)
      v |= uint64_t(p[i]) << (8 * i);
    p += n;
    addr += n;
    return v;
  }
  uint64_t uleb() {
    uint64_t v = 0;
    unsigned sh = 0;
    while (p < end) {
      uint8_t b = *p++;
      ++addr;
      if (sh < 64)
        v |= uint64_t(b & 0x7f) << sh;
      sh += 7;
      if (!(b & 0x80))
        return v;
    }
    ok = false;
    return v;
  }
  int64_t sleb() {
    int64_t v = 0;
    unsigned sh = 0;
    uint8_t b = 0x80;
    while (p < end && (b & 0x80)) {
      b = *p++;
      ++addr;
      if (sh < 64)
        v |= int64_t(b & 0x7f) << sh;
      sh += 7;
    }
    if (sh < 64 && (b & 0x40))
      v |= -(int64_t(1) << sh);
    return v;
  }
  /// A DW_EH_PE-encoded pointer (absptr, udata/sdata 2/4/8, pcrel).
  std::optional<uint64_t> encoded(uint8_t enc, unsigned ptrSize) {
    if (enc == 0xff)
      return std::nullopt;
    uint64_t at = addr;
    uint64_t v = 0;
    switch (enc & 0x0f) {
    case 0x00: v = take(ptrSize); break;
    case 0x01: v = uleb(); break;
    case 0x02: v = take(2); break;
    case 0x03: v = take(4); break;
    case 0x04: v = take(8); break;
    case 0x09: v = uint64_t(sleb()); break;
    case 0x0a: v = uint64_t(int64_t(int16_t(take(2)))); break;
    case 0x0b: v = uint64_t(int64_t(int32_t(take(4)))); break;
    case 0x0c: v = take(8); break;
    default: ok = false; return std::nullopt;
    }
    switch (enc & 0x70) {
    case 0x00: break;
    case 0x10: v += at; break; // pcrel
    default: return std::nullopt; // textrel/datarel/funcrel: not used for pc_begin
    }
    if (ptrSize == 4)
      v &= 0xffffffffu;
    return v;
  }
};

} // namespace

std::vector<uint64_t> service::ehFrameStarts(const BinaryImage &image) {
  std::vector<uint64_t> out;
  for (auto &[a, e] : ehFrameRanges(image))
    out.push_back(a);
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

std::vector<std::pair<uint64_t, uint64_t>> service::ehFrameRanges(const BinaryImage &image) {
  std::vector<std::pair<uint64_t, uint64_t>> out;
  const unsigned ptrSize =
      image.pointerBytes();
  for (const BinaryImage::Segment &seg : image.segments()) {
    if (seg.name != ".eh_frame" && seg.name != "__eh_frame")
      continue;
    const uint8_t *base = seg.bytes.data();
    const uint8_t *end = base + seg.bytes.size();
    std::map<uint64_t, uint8_t> cieEnc; // CIE address -> FDE pointer encoding
    const uint8_t *p = base;
    while (end - p >= 4) {
      Reader r{p, end, seg.addr + uint64_t(p - base)};
      uint64_t recAddr = r.addr;
      uint64_t len = r.take(4);
      if (len == 0)
        break; // terminator
      bool is64 = len == 0xffffffffu;
      if (is64)
        len = r.take(8);
      const uint8_t *body = r.p;
      if (!r.ok || uint64_t(end - body) < len)
        break;
      const uint8_t *next = body + len;
      uint64_t idAddr = r.addr;
      uint64_t id = r.take(is64 ? 8 : 4);
      if (id == 0) { // CIE
        unsigned version = unsigned(r.take(1));
        std::string aug;
        while (r.p < next && *r.p) {
          aug += char(*r.p);
          r.take(1);
        }
        r.take(1);
        if (aug.find("eh") != std::string::npos)
          r.take(ptrSize);
        if (version >= 4) {
          r.take(1); // address size
          r.take(1); // segment selector size
        }
        r.uleb();  // code alignment
        r.sleb();  // data alignment
        if (version == 1)
          r.take(1);
        else
          r.uleb(); // return address register
        uint8_t fdeEnc = 0; // absptr
        if (!aug.empty() && aug[0] == 'z') {
          r.uleb(); // augmentation data length
          for (size_t i = 1; i < aug.size() && r.ok; ++i) {
            char c = aug[i];
            if (c == 'R')
              fdeEnc = uint8_t(r.take(1));
            else if (c == 'P') {
              uint8_t pe = uint8_t(r.take(1));
              r.encoded(pe & 0x7f, ptrSize); // personality (indirect bit ignored)
            } else if (c == 'L')
              r.take(1);
            else if (c == 'S' || c == 'B' || c == 'G')
              ;
            else
              break;
          }
        }
        cieEnc[recAddr] = fdeEnc;
      } else { // FDE: id is the distance back to its CIE
        uint64_t cie = idAddr - id;
        auto it = cieEnc.find(cie);
        uint8_t enc = it != cieEnc.end() ? it->second : 0;
        if (auto pc = r.encoded(enc, ptrSize)) {
          // the range uses the same format without the pc-relative part
          uint64_t range = 0;
          if (auto rg = r.encoded(enc & 0x0f, ptrSize))
            range = *rg;
          if (range && image.isExecutable(*pc))
            out.push_back({*pc, *pc + range});
        }
      }
      p = next;
    }
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

//===----------------------------------------------------------------------===//
// The walk
//===----------------------------------------------------------------------===//

namespace {

/// One function's walk.
struct Walk {
  uint64_t entry = 0, end = 0;
  unsigned instructions = 0;
  std::vector<std::pair<uint64_t, uint64_t>> ranges; // covered [start, end), merged
  std::vector<uint64_t> insns;      // instruction addresses, sorted
  std::vector<uint64_t> condTargets; // targets of conditional branches it followed
  std::vector<uint64_t> calls;      // direct call targets in code
  std::vector<uint64_t> tailCalls;  // jumps to other starts
  std::vector<uint64_t> refs;       // code addresses taken (lea, immediates)
  std::vector<uint64_t> leaRefs;    // of them, taken with lea / adr (pointers for sure)
  std::vector<uint64_t> noRetCalls; // calls that ended a path
  std::vector<std::pair<uint64_t, uint64_t>> tableEdges; // jump of a jump table -> case
  std::vector<uint64_t> boundaries; // prologues reached after padding: other functions
  bool returns = false;             // a ret is reachable
  bool unresolved = false;          // an indirect jump without a table
  bool bad = false;                 // invalid/privileged code, wild jumps
  bool truncated = false;
  int score = 0;                    // prologue evidence
};

/// Shared, read-mostly state of the discovery.
struct Known {
  std::unordered_set<uint64_t> starts;   // function starts
  std::unordered_set<uint64_t> noReturn; // functions that never return
  std::unordered_set<uint64_t> trusted;  // starts from seeds, FDEs, calls
  std::unordered_map<uint64_t, uint64_t> fdeEnd; // exact ranges from .eh_frame
  std::vector<uint64_t> sorted;          // trusted starts, sorted (crossing checks)
  void sort() {
    sorted.assign(trusted.begin(), trusted.end());
    std::sort(sorted.begin(), sorted.end());
  }
  /// A known start in (lo, hi], other than `self`.
  bool startBetween(uint64_t lo, uint64_t hi, uint64_t self) const {
    for (auto it = std::upper_bound(sorted.begin(), sorted.end(), lo); it != sorted.end() && *it <= hi; ++it)
      if (*it != self)
        return true;
    return false;
  }
};

bool privileged(StringRef m) {
  static const char *const ms[] = {"in", "out", "insb", "insw", "insd", "outsb", "outsw", "outsd",
                                   "cli", "sti", "hlt", "iret", "iretd", "iretq", "sysret",
                                   "sysexit", "lgdt", "lidt", "lldt", "ltr", "wrmsr", "rdmsr",
                                   "invd", "wbinvd", "invlpg", "clts", "lmsw", "swapgs", "rsm"};
  for (const char *x : ms)
    if (m == x)
      return true;
  return false;
}

/// A register name of an operand text ("rax" in "[rax+rcx*4]").
std::string word(StringRef s) {
  size_t i = 0;
  while (i < s.size() && !std::isalnum(static_cast<unsigned char>(s[i])))
    ++i;
  size_t j = i;
  while (j < s.size() && std::isalnum(static_cast<unsigned char>(s[j])))
    ++j;
  return s.substr(i, j - i).str();
}

/// The operands of an AArch64 instruction, split at ", " (brackets off).
std::vector<std::string> operandsA64(StringRef t) {
  std::vector<std::string> v;
  size_t sp = t.find(' ');
  if (sp == StringRef::npos)
    return v;
  for (StringRef rest = t.substr(sp + 1); !rest.empty();) {
    auto [a, b] = rest.split(", ");
    v.push_back(a.trim(" []!").str());
    rest = b;
  }
  return v;
}
std::string wideA64(std::string r) { // w8 -> x8
  if (!r.empty() && r[0] == 'w')
    r[0] = 'x';
  return r;
}

/// The decoded part of one AArch64 function with its edges, for addresses
/// set far from their use (a jump table's before a loop, the br inside).
class FlowA64 {
public:
  FlowA64(uint64_t entry, const std::unordered_map<uint64_t, Insn> &byEnd,
          const std::vector<std::pair<uint64_t, uint64_t>> &tableEdges)
      : entry(entry) {
    for (auto &[end, in] : byEnd) {
      insns[in.addr] = &in;
      if (!in.endsFlow())
        preds[end].push_back(in.addr);
      if ((in.kind == Insn::Kind::Jump || in.kind == Insn::Kind::CondJump) && in.target)
        preds[*in.target].push_back(in.addr);
    }
    for (auto &[from, to] : tableEdges)
      preds[to].push_back(from);
  }

  /// The address `reg` holds before the instruction at `at`, when it is the
  /// same constant on every path there.
  std::optional<uint64_t> valueBefore(uint64_t at, const std::string &reg, int depth = 0) const {
    if (depth > 4 || reg.size() < 2 || reg[0] != 'x')
      return std::nullopt;
    std::optional<uint64_t> value;
    std::unordered_set<uint64_t> seen{at};
    std::vector<uint64_t> work{at};
    while (!work.empty()) {
      uint64_t a = work.back();
      work.pop_back();
      auto p = preds.find(a);
      // the caller's value, or a way in that is not known
      if (a == entry || p == preds.end())
        return std::nullopt;
      for (uint64_t from : p->second) {
        auto it = insns.find(from);
        if (it == insns.end())
          return std::nullopt;
        if (!writes(*it->second, reg)) {
          if (seen.insert(from).second)
            work.push_back(from);
          continue;
        }
        std::optional<uint64_t> v = result(*it->second, depth);
        if (!v || (value && *value != *v))
          return std::nullopt;
        value = v;
      }
    }
    return value;
  }

private:
  static bool writes(const Insn &in, const std::string &reg) {
    unsigned n = 0;
    if (in.kind == Insn::Kind::Call || in.kind == Insn::Kind::IndirectCall)
      return StringRef(reg).drop_front().getAsInteger(10, n) || n <= 18 || n == 30;
    std::vector<std::string> o = operandsA64(in.text);
    StringRef m = in.mnemonic, t = in.text;
    // pre- and post-indexed addresses
    if ((t.ends_with("]!") || t.contains("], ")) && t.contains("[" + reg))
      return true;
    if (m.starts_with("st") || m.starts_with("cmp") || m.starts_with("cmn") || m.starts_with("ccm") ||
        m.starts_with("tst") || m.starts_with("cb") || m.starts_with("tb") || m.starts_with("b.") ||
        m == "msr" || m.starts_with("prf"))
      // (store-exclusives write a status register; tbl/tbx vectors only)
      return m.contains("xr") || m.contains("xp") ? !o.empty() && wideA64(o[0]) == reg : false;
    if (!o.empty() && wideA64(o[0]) == reg)
      return true;
    // the second register of a pair, what an atomic returns
    return o.size() > 1 && wideA64(o[1]) == reg && !t.contains("[" + reg) &&
           (m.starts_with("ld") || m.starts_with("swp") || m.starts_with("cas"));
  }

  std::optional<uint64_t> result(const Insn &in, int depth) const {
    if (in.mnemonic == "adr" || in.mnemonic == "adrp")
      return in.memRef;
    std::vector<std::string> o = operandsA64(in.text);
    if (in.mnemonic == "mov" && o.size() == 2)
      return o[1][0] == 'x' && o[0][0] == 'x' ? valueBefore(in.addr, o[1], depth + 1) : std::nullopt;
    uint64_t lo = 0;
    if (in.mnemonic != "add" || o.size() != 3 || o[0][0] != 'x' || o[2].size() < 2 || o[2][0] != '#' ||
        StringRef(o[2]).drop_front().getAsInteger(0, lo))
      return std::nullopt;
    auto hi = valueBefore(in.addr, o[1], depth + 1);
    return hi ? std::optional<uint64_t>(*hi + lo) : std::nullopt;
  }

  uint64_t entry;
  std::unordered_map<uint64_t, const Insn *> insns;
  std::unordered_map<uint64_t, std::vector<uint64_t>> preds;
};

class Walker {
public:
  Walker(const BinaryImage &img, const Disassembler &dis, unsigned maxInsns)
      : img(img), dis(dis), maxInsns(maxInsns),
        a64(img.arch() == BinaryImage::Arch::AArch64),
        ptrSize(img.pointerBytes()) {}

  /// Whether a call to `t` never returns (known noreturn function, or an
  /// import / thunk / symbol with such a name).
  bool callNoReturn(uint64_t t, const Known &k) const {
    if (k.noReturn.count(t))
      return true;
    if (auto imp = img.importAt(t); imp && isNoReturnName(*imp))
      return true;
    if (auto sym = img.symbolAt(t); sym && isNoReturnName(*sym))
      return true;
    return false;
  }

  /// Walks the function at `entry`. With `avoid` (sorted, merged ranges)
  /// the walk stops as soon as it reaches code in them (marked bad: a
  /// candidate overlapping known code).
  Walk walk(uint64_t entry, const Known &k,
            const std::vector<std::pair<uint64_t, uint64_t>> *avoid = nullptr) const {
    Walk w;
    w.entry = w.end = entry;
    std::unordered_set<uint64_t> seen;
    std::vector<std::pair<uint64_t, uint64_t>> spans; // instruction [a, a+len)
    std::vector<uint64_t> work{entry};
    w.score = prologueScore(entry);
    // decoded instructions by the address they end at (predecessor chains
    // for table bounds found later), and tables waiting for a bound
    std::unordered_map<uint64_t, Insn> byEnd;
    std::vector<Insn> deferred;
    std::vector<std::pair<uint64_t, uint64_t>> tableEdges; // br -> case
    std::unordered_set<uint64_t> tableBases; // what case offsets are added to
    for (int pass = 0; pass < 4; ++pass) {
    while (!work.empty()) {
      uint64_t a = work.back();
      work.pop_back();
      // the last instructions of this straight run (jump table patterns)
      std::vector<Insn> hist;
      bool first = true;
      bool padded = false; // nop padding just decoded in this run
      while (!seen.count(a)) {
        if (!img.isExecutable(a)) {
              w.bad = w.bad || a == entry;
          break;
        }
        if (!first && a != entry && k.starts.count(a)) {
          // fell through into another function: its code, not ours
          w.tailCalls.push_back(a);
          break;
        }
        if (seen.size() >= maxInsns) {
          w.truncated = true;
          work.clear();
          break;
        }
        first = false;
        if (avoid) {
          auto it = std::upper_bound(avoid->begin(), avoid->end(), std::make_pair(a, UINT64_MAX));
          if (it != avoid->begin() && a < std::prev(it)->second) {
            w.bad = true;
            work.clear();
            break;
          }
        }
        Insn in = dis.decode(img, a);
        if (in.kind == Insn::Kind::Invalid || in.length == 0) {
          seen.insert(a);
          w.bad = true;
          break;
        }
        // Compiled code does not fall through padding into an aligned
        // prologue: that is the next function (whose start nothing named,
        // e.g. after a call of an unknown noreturn function).
        if (in.mnemonic == "nop") {
          padded = true;
        } else if (padded) {
          padded = false;
          const bool aligned = a64 ? a % 4 == 0 : a % 16 == 0;
          if (aligned && a != entry && prologueScore(a) >= 3) {
            w.boundaries.push_back(a);
            break;
          }
        }
        seen.insert(a);
        if (privileged(in.mnemonic))
          w.bad = true;
        spans.push_back({a, a + in.length});
        w.end = std::max(w.end, a + in.length);
        for (const std::optional<uint64_t> &r : {in.memRef, in.absRef})
          if (r && img.isExecutable(*r) && in.kind != Insn::Kind::Jump &&
              in.kind != Insn::Kind::CondJump && in.kind != Insn::Kind::Call)
          {
            w.refs.push_back(*r);
            if (in.mnemonic == "lea" || in.mnemonic == "adr" || in.mnemonic == "adrp")
              w.leaRefs.push_back(*r);
          }
        // (AArch64 compilers schedule other code between the table's address
        // and the br)
        if (hist.size() >= (a64 ? 24 : 8))
          hist.erase(hist.begin());
        hist.push_back(in);
        byEnd[a + in.length] = in;
        if (in.kind == Insn::Kind::Call || in.kind == Insn::Kind::IndirectCall) {
          bool noRet = false;
          if (in.target) {
            if (img.isExecutable(*in.target))
              w.calls.push_back(*in.target);
            noRet = callNoReturn(*in.target, k);
          } else if (in.memRef || in.absRef) { // call [IAT slot]
            uint64_t slot = in.memRef ? *in.memRef : *in.absRef;
            if (auto imp = img.importAt(slot)) {
              noRet = isNoReturnName(*imp);
            } else if (auto own = img.pltSlotTarget(slot)) { // (-fno-plt)
              w.calls.push_back(*own);
              noRet = callNoReturn(*own, k);
            }
          }
          if (noRet) {
            w.noRetCalls.push_back(a);
            break;
          }
        } else if (in.kind == Insn::Kind::Jump && in.target) {
          uint64_t t = *in.target;
          if (t != entry && k.starts.count(t))
            w.tailCalls.push_back(t);
          else if (!img.isExecutable(t))
            w.bad = true;
          // a jump across another function's start: a tail call to a
          // function nothing calls directly
          else if (tailJump(t, entry, k, a + in.length))
            w.tailCalls.push_back(t);
          else
            work.push_back(t);
        } else if (in.kind == Insn::Kind::CondJump && in.target) {
          uint64_t t = *in.target;
          w.condTargets.push_back(t);
          if (t != entry && k.starts.count(t))
            w.tailCalls.push_back(t);
          else if (!img.isExecutable(t))
            w.bad = true;
          // a jump across another function's start: a tail call to a
          // function nothing calls directly
          else if (tailJump(t, entry, k, a + in.length))
            w.tailCalls.push_back(t);
          else
            work.push_back(t);
        } else if (in.kind == Insn::Kind::IndirectJump) {
          if (a64)
            if (auto base = tableBaseA64(hist))
              tableBases.insert(*base);
          bool bounded = false;
          bool far = false;
          std::vector<uint64_t> cases = jumpTable(in, hist, entry, k, &bounded, nullptr, &far);
          if (pass < 3 && (far || (!bounded && !cases.empty()))) {
            // the bounds check, or the ways to what sets the table's
            // address, may be decoded later
            deferred.push_back(in);
            cases.clear();
            break;
          }
          if (cases.empty()) {
            // jmp [IAT slot]: an import thunk (a tail call): it returns as
            // the import does
            uint64_t slot = in.memRef ? *in.memRef : in.absRef ? *in.absRef : 0;
            std::optional<std::string> imp = slot ? img.importAt(slot) : std::nullopt;
            if (!imp)
              w.unresolved = true;
            else if (isNoReturnName(*imp))
              w.noRetCalls.push_back(a);
            else
              w.returns = true;
          }
          for (uint64_t c : cases) {
            work.push_back(c);
            tableEdges.push_back({a, c});
          }
        } else if (in.kind == Insn::Kind::Ret) {
          w.returns = true;
        }
        if (in.endsFlow())
          break;
        a += in.length;
      }
    }
    if (deferred.empty())
      break;
    // deferred tables: their straight-line predecessors from what is
    // decoded now (the bounds check is usually a few instructions back)
    std::vector<Insn> again;
    std::optional<FlowA64> flow;
    if (a64)
      flow.emplace(entry, byEnd, tableEdges);
    for (const Insn &j : deferred) {
      std::vector<Insn> chain{j};
      for (uint64_t at = j.addr; chain.size() < (a64 ? 24 : 12);) {
        auto it = byEnd.find(at);
        if (it == byEnd.end())
          break;
        chain.insert(chain.begin(), it->second);
        at = it->second.addr;
      }
      bool bounded = false;
      std::vector<uint64_t> cases = jumpTable(j, chain, entry, k, &bounded, flow ? &*flow : nullptr);
      if (bounded || pass >= 2) {
        if (!bounded && cases.size() > 64) // no bound found: the first cases only
          cases.resize(64);
        if (cases.empty())
          w.unresolved = true;
        for (uint64_t c : cases) {
          tableEdges.push_back({j.addr, c});
          if (!seen.count(c))
            work.push_back(c);
        }
      } else {
        again.push_back(j);
      }
    }
    deferred = std::move(again);
    if (work.empty() && deferred.empty())
      break;
    }
    for (auto *refs : {&w.refs, &w.leaRefs})
      llvm::erase_if(*refs, [&](uint64_t r) { return tableBases.count(r) != 0; });
    w.tableEdges = std::move(tableEdges);
    w.instructions = unsigned(seen.size());
    // Instructions overlapping each other: decoded into the middle of one.
    std::sort(spans.begin(), spans.end());
    w.insns.reserve(spans.size());
    for (auto &sp : spans)
      w.insns.push_back(sp.first);
    for (size_t i = 0; i < spans.size(); ++i) {
      if (i && spans[i].first < spans[i - 1].second)
        w.bad = true;
      if (!w.ranges.empty() && spans[i].first <= w.ranges.back().second)
        w.ranges.back().second = std::max(w.ranges.back().second, spans[i].second);
      else
        w.ranges.push_back(spans[i]);
    }
    return w;
  }

  /// Whether a direct jump from the function at `entry` to `t` (not a known
  /// start) leaves it: outside its .eh_frame range when it has one, else
  /// across a trusted start.
  bool tailJump(uint64_t t, uint64_t entry, const Known &k, uint64_t jumpEnd) const {
    if (auto it = k.fdeEnd.find(entry); it != k.fdeEnd.end())
      return t < entry || t >= it->second;
    if (t > entry ? k.startBetween(entry, t, entry) : k.startBetween(t, entry - 1, entry))
      return true;
    // compilers put `bti c` (a call may land here) at function entries only
    if (a64 && t != entry) {
      Insn in = dis.decode(img, t);
      if (in.mnemonic == "bti" &&
          (StringRef(in.text).contains(" c") || StringRef(in.text).contains(" jc")))
        return true;
    }
    // a jump to an aligned prologue right after padding: the next function
    // (thunks like "xor r9d, r9d; jmp impl")
    // (a thunk's jump over nothing but padding needs no prologue there)
    // (after aligned padding, or after int3 filler at any alignment: a
    // compiler puts int3 only between functions; a ret right before is
    // not enough, shrink-wrapped bodies follow early returns)
    auto int3Before = [&] {
      llvm::ArrayRef<uint8_t> b = img.bytesAt(t - 1);
      return !a64 && !b.empty() && b[0] == 0xcc;
    };
    if (!(t > entry && (afterPadding(t) || int3Before())))
      return false;
    uint64_t p = jumpEnd;
    for (unsigned pad; p < t && (pad = paddingAt(p));)
      p += pad;
    return p == t || prologueScore(t) >= 3;
  }

  bool isA64() const { return a64; }

  /// Whether the instruction before `a` ends the flow (ret, jmp, int3,
  /// padding): nothing falls into `a`.
  bool afterFlowEnd(uint64_t a) const {
    if (afterPadding(a))
      return true;
    if (!a64) { // int3 filler (MSVC aligns to 4 or 8 too)
      llvm::ArrayRef<uint8_t> b = img.bytesAt(a - 1);
      if (!b.empty() && b[0] == 0xcc)
        return true;
    }
    if (a64) {
      if (img.bytesAt(a - 4).size() < 4)
        return false;
      Insn in = dis.decode(img, a - 4);
      return in.kind != Insn::Kind::Invalid && in.endsFlow();
    }
    for (unsigned back : {1u, 2u, 5u}) {
      llvm::ArrayRef<uint8_t> b = img.bytesAt(a - back);
      if (b.empty())
        continue;
      Insn in = dis.decode(img, a - back);
      if (in.kind != Insn::Kind::Invalid && in.length == back &&
          (in.kind == Insn::Kind::Ret || in.kind == Insn::Kind::Jump))
        return true;
    }
    return false;
  }

  /// Whether `a` is aligned and the bytes before it are padding that
  /// follows a flow-ending instruction.
  bool afterPadding(uint64_t a) const {
    if (a64 ? a % 4 : a % 16)
      return false;
    llvm::ArrayRef<uint8_t> b = img.bytesAt(a - 1);
    if (b.empty())
      return false;
    if (a64)
      return paddingAt(a - 4) != 0;
    // int3 runs, or a multi-byte nop ending at a (decode from a few back)
    if (b[0] == 0xcc || b[0] == 0x90)
      return true;
    for (unsigned back = 2; back <= 11; ++back) {
      Insn in = dis.decode(img, a - back);
      if (in.kind != Insn::Kind::Invalid && in.length == back && in.mnemonic == "nop")
        return true;
    }
    return false;
  }

  /// "mov qword ptr [rsp+0x08], rbx": a store of a register to the caller's
  /// home area (rsp+8..0x20) or just below (shadow saves into the frame).
  static bool homeSpill(StringRef t) {
    size_t lb = t.find("[rsp+0x"), comma = t.find(',');
    if (lb == StringRef::npos || comma == StringRef::npos || lb > comma)
      return false;
    size_t rb = t.find(']', lb);
    uint64_t off = 0;
    if (rb == StringRef::npos || t.slice(lb + 7, rb).getAsInteger(16, off))
      return false;
    StringRef src = t.substr(comma + 1).trim();
    return off >= 8 && off <= 0x20 && off % 8 == 0 && !src.starts_with("0x") && !src.contains('[');
  }

  /// Prologue evidence at `a` (x86: endbr64, frame setup, callee-saved
  /// pushes, stack allocation, Win64 home spills; AArch64: pac/bti, frame
  /// record, stack allocation).
  int prologueScore(uint64_t a) const {
    int score = 0, pushes = 0;
    std::string prev;
    for (int i = 0; i < 5; ++i) {
      if (!img.isExecutable(a))
        break;
      Insn in = dis.decode(img, a);
      if (in.kind == Insn::Kind::Invalid || in.length == 0)
        return score - 4;
      // an import thunk: jmp [IAT slot] (x86) at the start
      if (i == 0 && in.kind == Insn::Kind::IndirectJump) {
        uint64_t slot = in.memRef ? *in.memRef : in.absRef ? *in.absRef : 0;
        if (slot && img.importAt(slot))
          return 4;
      }
      StringRef m = in.mnemonic, t = in.text;
      const int before = score;
      if (a64) {
        // (`pacia x30, sp` is the Armv8.3 encoding of the same signing)
        if (m == "paciasp" || m == "pacibsp" || (m == "hint" && (t.contains("#25") || t.contains("#27"))) ||
            ((m == "pacia" || m == "pacib") && t.contains(" x30, sp")))
          score += 3;
        else if (m == "bti" && (t.contains(" c") || t.contains(" jc")))
          score += 2;
        else if (m == "stp" && t.contains("x29, x30") && t.contains("[sp"))
          score += 3;
        else if (m == "sub" && t.contains("sp, sp"))
          score += 2;
        else if (m == "stp" && t.contains("[sp"))
          score += 1;
      } else {
        if (m == "endbr64" || m == "endbr32")
          score += 2;
        else if (m == "push" && (t.contains("rbp") || t.contains("ebp")))
          score += 1, ++pushes;
        else if (m == "mov" && (t == "mov rbp, rsp" || t == "mov ebp, esp") && prev.find("push") == 0)
          score += 2;
        else if (m == "push" && pushes < 3 &&
                 (t.contains("rbx") || t.contains("r12") || t.contains("r13") || t.contains("r14") ||
                  t.contains("r15") || t.contains("rsi") || t.contains("rdi") || t.contains("ebx") ||
                  t.contains("esi") || t.contains("edi")))
          score += 1, ++pushes;
        else if (m == "sub" && (t.starts_with("sub rsp, ") || t.starts_with("sub esp, ")))
          score += 2;
        else if (img.isPE() &&
                 (m == "mov" || m == "movaps" || m == "movups" || m == "movdqa") && homeSpill(t))
          score += 2; // Win64: arguments / callee-saved registers spilled to the home slots
        else if (m == "mov" && t.starts_with("mov r11, rsp"))
          score += 1;
        else if (m == "lea" && t.starts_with("lea rsp, "))
          score += 1;
        else if (m == "lea" && (t.starts_with("lea rbp, qword ptr [rsp") || t.starts_with("lea ebp, dword ptr [esp")))
          score += 2; // MSVC frame pointer into the frame
      }
      prev = t.str();
      // evidence is a run from the first instruction: register moves may
      // sit in it (arguments kept), anything else ends it (bytes before a
      // function, such as an XFG hash, decode to a few junk instructions
      // that run into its prologue)
      if (score == before && !((m == "mov" || m == "movaps") && !t.contains('[')))
        break;
      if (in.endsFlow() || in.kind == Insn::Kind::Call)
        break;
      a += in.length;
    }
    return score;
  }

  /// Bytes of padding at `a` (int3, nop forms, zeros; AArch64 nop/udf/0).
  unsigned paddingAt(uint64_t a) const {
    llvm::ArrayRef<uint8_t> b = img.bytesAt(a);
    if (b.empty())
      return 0;
    if (a64) {
      if (b.size() < 4)
        return 0;
      uint32_t wd = uint32_t(b[0]) | uint32_t(b[1]) << 8 | uint32_t(b[2]) << 16 | uint32_t(b[3]) << 24;
      return wd == 0 || wd == 0xd503201f || (wd & 0xffff0000u) == 0 ? 4 : 0;
    }
    if (b[0] == 0xcc || b[0] == 0x90 || b[0] == 0x00)
      return 1;
    Insn in = dis.decode(img, a);
    if (in.kind != Insn::Kind::Invalid && in.mnemonic == "nop")
      return in.length;
    if (in.kind != Insn::Kind::Invalid && in.mnemonic == "int3")
      return in.length;
    return 0;
  }

private:
  /// The case targets of a jump table at an indirect jump: absolute
  /// tables (jmp [table+reg*8]), relative ones (lea base; movsxd r,
  /// [base+idx*4]; add r, base; jmp r) and MSVC's image-relative ones
  /// (mov r32, [imagebase+idx*4+rva]; add r, imagebase; jmp r).
  /// AArch64 only: `flow` finds a table address set outside `hist`; without
  /// it `far` tells that one is.
  std::vector<uint64_t> jumpTable(const Insn &jmp, const std::vector<Insn> &hist, uint64_t entry,
                                  const Known &k, bool *bounded, const FlowA64 *flow = nullptr,
                                  bool *far = nullptr) const {
    *bounded = false;
    std::vector<uint64_t> out;
    if (a64)
      return jumpTableA64(jmp, hist, entry, k, bounded, flow, far);
    // The table's size from the bounds check before it: cmp idx, N; ja
    // default (N + 1 entries) or jae (N entries).
    unsigned limit = 2048;
    for (int i = int(hist.size()) - 1; i > 0; --i) {
      StringRef m = hist[i].mnemonic;
      if (m != "ja" && m != "jae" && m != "jnbe" && m != "jnb")
        continue;
      StringRef c = hist[i - 1].text;
      if (hist[i - 1].mnemonic != "cmp")
        break;
      size_t comma = c.rfind(", ");
      uint64_t n = 0;
      StringRef imm = comma == StringRef::npos ? StringRef() : c.substr(comma + 2);
      bool ok = imm.consume_front("0x") ? !imm.getAsInteger(16, n) : !imm.getAsInteger(10, n);
      if (ok && n < 4096) {
        limit = unsigned(n) + (m == "ja" || m == "jnbe" ? 1 : 0);
        *bounded = true;
      }
      break;
    }
    auto fde = k.fdeEnd.find(entry);
    auto plausible = [&](uint64_t t) {
      if (fde != k.fdeEnd.end())
        return t >= entry && t < fde->second;
      return img.isExecutable(t) && t + 0x10000 >= entry && t < entry + 0x400000 &&
             (t == entry || !k.starts.count(t));
    };
    auto read = [&](uint64_t at, unsigned n) -> std::optional<uint64_t> {
      llvm::ArrayRef<uint8_t> b = img.bytesAt(at);
      if (b.size() < n)
        return std::nullopt;
      uint64_t v = 0;
      for (unsigned i = 0; i < n; ++i)
        v |= uint64_t(b[i]) << (8 * i);
      return v;
    };
    StringRef jt = jmp.text;
    // jmp qword ptr [table+reg*8]
    if (jt.contains("*8") || jt.contains("*4")) {
      std::optional<uint64_t> table = jmp.absRef ? jmp.absRef : jmp.memRef;
      unsigned es = jt.contains("*8") ? 8 : 4;
      if (table && !img.isExecutable(*table) && es == ptrSize) {
        for (unsigned i = 0; i < limit; ++i) {
          auto v = read(*table + uint64_t(i) * es, es);
          if (!v || !plausible(*v))
            break;
          out.push_back(*v);
        }
        return out;
      }
    }
    // jmp reg: the register's computation in the run before it
    std::string reg = word(jt.drop_front(jmp.mnemonic.size()));
    if (reg.empty())
      return out;
    auto low32 = [](const std::string &r) {
      static const std::map<std::string, std::string> m = {
          {"rax", "eax"}, {"rbx", "ebx"}, {"rcx", "ecx"}, {"rdx", "edx"}, {"rsi", "esi"}, {"rdi", "edi"},
          {"rbp", "ebp"}, {"rsp", "esp"}};
      if (auto it = m.find(r); it != m.end())
        return it->second;
      if (!r.empty() && r[0] == 'r' && std::isdigit(static_cast<unsigned char>(r.back())))
        return r + "d";
      return r;
    };
    // add reg, base   (base: lea base, [rip+X])
    std::optional<uint64_t> base;
    std::string baseReg;
    int addAt = -1;
    for (int i = int(hist.size()) - 2; i >= 0; --i) {
      StringRef t = hist[i].text;
      if (hist[i].mnemonic == "add" && word(t.drop_front(3)) == reg) {
        baseReg = word(t.substr(t.find(',') + 1));
        addAt = i;
        break;
      }
    }
    if (addAt < 0)
      return out;
    for (int i = addAt - 1; i >= 0; --i)
      if (hist[i].mnemonic == "lea" && word(StringRef(hist[i].text).drop_front(3)) == baseReg &&
          hist[i].memRef) {
        base = hist[i].memRef;
        break;
      }
    // the load into reg: movsxd reg, dword ptr [b+i*4(+disp)] or
    // mov reg32, dword ptr [b+i*4+disp]
    for (int i = addAt - 1; i >= 0; --i) {
      const Insn &ld = hist[i];
      StringRef t = ld.text;
      std::string dst = word(t.drop_front(ld.mnemonic.size()));
      if (!((ld.mnemonic == "movsxd" && dst == reg) || (ld.mnemonic == "mov" && dst == low32(reg))))
        continue;
      if (!t.contains("*4"))
        return out;
      // displacement inside the brackets, if any
      uint64_t disp = 0;
      size_t lb = t.find('['), rb = t.find(']');
      if (lb != StringRef::npos && rb != StringRef::npos) {
        StringRef inner = t.slice(lb + 1, rb);
        size_t plus = inner.rfind("+0x");
        if (plus != StringRef::npos)
          inner.substr(plus + 3).getAsInteger(16, disp);
      }
      if (!base)
        return out;
      uint64_t table = *base + disp; // relative (disp 0) or image-relative (base = image base)
      for (unsigned e = 0; e < limit; ++e) {
        auto v = read(table + uint64_t(e) * 4, 4);
        if (!v)
          break;
        uint64_t t2 = ld.mnemonic == "movsxd" ? *base + uint64_t(int64_t(int32_t(uint32_t(*v))))
                                              : *base + uint32_t(*v);
        if (!plausible(t2))
          break;
        out.push_back(t2);
      }
      return out;
    }
    return out;
  }

  /// The address case offsets are added to right before a br (the last of
  /// `hist`): adr xB, base; add xT, xB, xO...; br xT. It is a place in the
  /// function (often its first case), not a pointer to one.
  static std::optional<uint64_t> tableBaseA64(const std::vector<Insn> &hist) {
    std::vector<std::string> o = operandsA64(hist.back().text);
    if (o.empty())
      return std::nullopt;
    std::string want = wideA64(o[0]);
    bool added = false;
    for (int i = int(hist.size()) - 2; i >= 0; --i) {
      o = operandsA64(hist[i].text);
      if (o.empty() || wideA64(o[0]) != want || StringRef(hist[i].mnemonic).starts_with("st") ||
          StringRef(hist[i].mnemonic).starts_with("cmp"))
        continue;
      if (added)
        return hist[i].mnemonic == "adr" ? hist[i].memRef : std::nullopt;
      if (hist[i].mnemonic != "add" || o.size() < 3 || (o[2][0] != 'x' && o[2][0] != 'w'))
        return std::nullopt;
      added = true;
      want = wideA64(o[1]);
    }
    return std::nullopt;
  }

  /// AArch64: "br xT" with xT loaded from an absolute table (adr/adrp xB,
  /// table; ldr xT, [xB, xI(, lsl #3)]) or computed from a relative one
  /// (ldrb/ldrh/ldrsw wO, [xTab, xI...]; adr xB, base; add xT, xB, xO(, sxtw)
  /// (, lsl #2)). The bound comes from "cmp xI, #N; b.hi/b.hs".
  std::vector<uint64_t> jumpTableA64(const Insn &jmp, const std::vector<Insn> &hist, uint64_t entry,
                                     const Known &k, bool *bounded, const FlowA64 *flow,
                                     bool *far) const {
    std::vector<uint64_t> out;
    auto regs = operandsA64;
    auto norm = wideA64;
    std::vector<std::string> jo = regs(jmp.text);
    if (jo.empty())
      return out;
    std::string target = norm(jo[0]);
    unsigned limit = 1024;
    for (int i = int(hist.size()) - 1; i > 0; --i) {
      StringRef m = hist[i].mnemonic;
      if (!(m == "b.hi" || m == "b.hs" || m == "b.cs"))
        continue;
      if (hist[i - 1].mnemonic == "cmp") {
        std::vector<std::string> c = regs(hist[i - 1].text);
        uint64_t n = 0;
        if (c.size() == 2 && c[1].size() > 1 && c[1][0] == '#' &&
            !StringRef(c[1]).drop_front().getAsInteger(0, n) && n < 4096) {
          limit = unsigned(n) + (m == "b.hi" ? 1 : 0);
          *bounded = true;
        }
      }
      break;
    }
    auto fde = k.fdeEnd.find(entry);
    auto plausible = [&](uint64_t t) {
      if (t % 4)
        return false;
      if (fde != k.fdeEnd.end())
        return t >= entry && t < fde->second;
      return img.isExecutable(t) && t >= entry && t < entry + 0x100000 && !k.startBetween(entry, t, entry);
    };
    auto read = [&](uint64_t at, unsigned n) -> std::optional<uint64_t> {
      llvm::ArrayRef<uint8_t> b = img.bytesAt(at);
      if (b.size() < n)
        return std::nullopt;
      uint64_t v = 0;
      for (unsigned i = 0; i < n; ++i)
        v |= uint64_t(b[i]) << (8 * i);
      return v;
    };
    auto beforeHist = [&](const std::string &reg) -> std::optional<uint64_t> {
      if (flow)
        return flow->valueBefore(hist.front().addr, reg);
      if (far)
        *far = true;
      return std::nullopt;
    };
    // address held by a register at the end of hist: adr, or adrp + add
    auto addrOf = [&](const std::string &reg, int before) -> std::optional<uint64_t> {
      for (int i = before - 1; i >= 0; --i) {
        std::vector<std::string> o = regs(hist[i].text);
        if (o.empty() || norm(o[0]) != reg)
          continue;
        if ((hist[i].mnemonic == "adr" || hist[i].mnemonic == "adrp" || hist[i].mnemonic == "add") &&
            hist[i].memRef)
          return hist[i].memRef;
        if (hist[i].mnemonic == "add" && o.size() == 3 && o[2].size() > 1 && o[2][0] == '#') {
          uint64_t lo = 0;
          if (StringRef(o[2]).drop_front().getAsInteger(0, lo))
            return std::nullopt;
          if (auto hi = [&]() -> std::optional<uint64_t> {
                for (int j = i - 1; j >= 0; --j) {
                  std::vector<std::string> p = regs(hist[j].text);
                  if (!p.empty() && norm(p[0]) == norm(o[1]))
                    return hist[j].mnemonic == "adrp" ? hist[j].memRef : std::nullopt;
                }
                return beforeHist(norm(o[1]));
              }())
            return *hi + lo;
        }
        return std::nullopt;
      }
      return beforeHist(reg);
    };
    for (int i = int(hist.size()) - 2; i >= 0; --i) {
      std::vector<std::string> o = regs(hist[i].text);
      if (o.empty() || norm(o[0]) != target)
        continue;
      StringRef m = hist[i].mnemonic;
      if (m == "ldr" && o.size() >= 3 && o[0][0] == 'x') { // absolute table
        auto table = addrOf(norm(o[1]), i);
        if (!table || img.isExecutable(*table))
          return out;
        for (unsigned e = 0; e < limit; ++e) {
          auto v = read(*table + 8ull * e, 8);
          if (!v || !plausible(*v))
            break;
          out.push_back(*v);
        }
        return out;
      }
      if (m == "add" && o.size() >= 3) { // base + (entry << shift)
        auto base = addrOf(norm(o[1]), i);
        std::string off = norm(o[2]);
        unsigned shift = 0;
        for (size_t x = 3; x < o.size(); ++x)
          if (StringRef(o[x]).starts_with("lsl #"))
            StringRef(o[x]).drop_front(5).getAsInteger(10, shift);
        if (!base)
          return out;
        for (int j = i - 1; j >= 0; --j) {
          std::vector<std::string> l = regs(hist[j].text);
          if (l.size() < 3 || norm(l[0]) != off)
            continue;
          StringRef lm = hist[j].mnemonic;
          unsigned es = lm == "ldrb" ? 1 : lm == "ldrh" ? 2 : (lm == "ldrsw" || lm == "ldr") ? 4 : 0;
          bool sgn = lm == "ldrsw" || lm == "ldrsb" || lm == "ldrsh";
          if (lm == "ldrsb") es = 1;
          if (lm == "ldrsh") es = 2;
          auto table = addrOf(norm(l[1]), j);
          if (!es || !table)
            return out;
          for (unsigned e = 0; e < limit; ++e) {
            auto v = read(*table + uint64_t(es) * e, es);
            if (!v)
              break;
            int64_t d = sgn ? int64_t(*v << (64 - 8 * es)) >> (64 - 8 * es) : int64_t(*v);
            uint64_t t = *base + uint64_t(d << shift);
            if (!plausible(t))
              break;
            out.push_back(t);
          }
          return out;
        }
        return out;
      }
      return out;
    }
    return out;
  }

  const BinaryImage &img;
  const Disassembler &dis;
  unsigned maxInsns;
  bool a64;
  unsigned ptrSize;
};

} // namespace

struct FunctionWalker::Impl {
  Known known;
};

FunctionWalker::FunctionWalker(const BinaryImage &image,
                               const std::vector<DiscoveredFunction> &functions)
    : impl(std::make_unique<Impl>()) {
  Known &k = impl->known;
  for (const DiscoveredFunction &f : functions) {
    k.starts.insert(f.addr);
    if (f.source != FunctionSource::Pointer && f.source != FunctionSource::Prologue &&
        f.source != FunctionSource::Jump)
      k.trusted.insert(f.addr);
    if (f.noReturn)
      k.noReturn.insert(f.addr);
  }
  for (auto &[a, e] : ehFrameRanges(image))
    k.fdeEnd[a] = std::max(k.fdeEnd[a], e);
  k.sort();
}

FunctionWalker::~FunctionWalker() = default;

FunctionExtent FunctionWalker::walk(const BinaryImage &image, const Disassembler &dis,
                                    uint64_t entry, unsigned maxInstructions) const {
  Walk w = Walker(image, dis, maxInstructions).walk(entry, impl->known);
  FunctionExtent ext;
  ext.entry = entry;
  ext.end = w.end;
  ext.instructions.insert(w.insns.begin(), w.insns.end());
  ext.calls.insert(w.calls.begin(), w.calls.end());
  ext.tailCalls.insert(w.tailCalls.begin(), w.tailCalls.end());
  ext.tableEdges.insert(w.tableEdges.begin(), w.tableEdges.end());
  ext.truncated = w.truncated;
  ext.exact = impl->known.starts.count(entry) != 0;
  return ext;
}

//===----------------------------------------------------------------------===//
// The discovery
//===----------------------------------------------------------------------===//

std::vector<DiscoveredFunction>
service::discoverFunctions(const BinaryImage &img, const Disassembler &dis,
                           const std::vector<std::pair<uint64_t, FunctionSource>> &seeds,
                           const DiscoveryOptions &opts, DiscoveryProgress *progress) {
  const unsigned threads = opts.threads ? opts.threads : std::max(1u, std::thread::hardware_concurrency());
  const std::atomic<bool> *cancel = progress ? &progress->cancel : nullptr;
  auto phase = [&](const char *p) {
    if (progress)
      progress->setPhase(p);
  };
  Walker walker(img, dis, opts.maxInstructions);

  Known known;
  std::map<uint64_t, FunctionSource> source; // start -> best source
  std::map<uint64_t, Walk> walks;
  std::mutex mu; // known, source, walks

  const bool a64 = img.arch() == BinaryImage::Arch::AArch64;
  // An AArch64 `bti j` (jump-only) landing pad is, by the BTI contract, the
  // target of an indirect branch (a `br` jump-table case), never a call or a
  // function entry -- those are `bti c` or `bti jc`. A guessed start there
  // (the `adr` base of a code-relative jump table is taken as a pointer, and
  // its target is the first case) fragments the enclosing function into one
  // bogus "function" per switch case. Reject such a start unless it comes
  // from an authoritative source (a real call, a seed, an FDE).
  auto branchOnlyLandingPad = [&](uint64_t a) {
    if (!a64 || a % 4 || !img.isExecutable(a))
      return false;
    Insn in = dis.decode(img, a);
    StringRef t = in.text;
    return in.mnemonic == "bti" && t.contains(" j") && !t.contains(" c") &&
           !t.contains("jc");
  };
  auto better = [](FunctionSource a, FunctionSource b) { return int(a) < int(b); };
  auto addStart = [&](uint64_t a, FunctionSource s) { // with mu held; true if new
    if (s != FunctionSource::Seed && s != FunctionSource::EhFrame &&
        s != FunctionSource::Call && branchOnlyLandingPad(a))
      return false;
    auto [it, fresh] = source.try_emplace(a, s);
    if (!fresh && better(s, it->second))
      it->second = s;
    if (fresh)
      known.starts.insert(a);
    if (s == FunctionSource::Seed || s == FunctionSource::EhFrame || s == FunctionSource::Guard ||
        s == FunctionSource::Call)
      known.trusted.insert(a);
    return fresh;
  };

  phase("seeds");
  for (auto &[a, s] : seeds)
    if (img.isExecutable(a))
      addStart(a, s);
  for (uint64_t a : img.guardFunctions())
    addStart(a, FunctionSource::Guard);
  if (opts.ehFrame)
    for (auto &[a, e] : ehFrameRanges(img)) {
      addStart(a, FunctionSource::EhFrame);
      known.fdeEnd[a] = std::max(known.fdeEnd[a], e);
    }

  // FDE ranges sorted by start: a jump into the middle of one (a .cold
  // part jumping back into its function) is not a function start.
  std::vector<std::pair<uint64_t, uint64_t>> fdes(known.fdeEnd.begin(), known.fdeEnd.end());
  std::sort(fdes.begin(), fdes.end());
  auto insideFde = [&](uint64_t t) {
    auto it = std::upper_bound(fdes.begin(), fdes.end(), std::make_pair(t, UINT64_MAX));
    return it != fdes.begin() && std::prev(it)->first < t && t < std::prev(it)->second;
  };

  // Walks every start in `todo` and, through their direct calls, every
  // function they reach: in rounds, each walking its starts in parallel
  // against a snapshot of the known starts (no locks while walking); the
  // call targets new in a round are the next round.
  auto rounds = [&](std::vector<uint64_t> todo) {
    while (!todo.empty() && !(cancel && cancel->load())) {
      Known snap;
      {
        std::lock_guard<std::mutex> g(mu);
        snap = known;
      }
      snap.sort();
      std::vector<Walk> out(todo.size());
      std::atomic<size_t> next{0};
      std::vector<std::thread> ts;
      for (unsigned t = 0; t < std::min<size_t>(threads, todo.size()); ++t)
        ts.emplace_back([&] {
          for (size_t i; (i = next++) < todo.size();) {
            if (cancel && cancel->load())
              return;
            out[i] = walker.walk(todo[i], snap);
            if (progress)
              ++progress->walked;
          }
        });
      for (auto &t : ts)
        t.join();
      std::vector<uint64_t> fresh;
      {
        std::lock_guard<std::mutex> g(mu);
        for (size_t i = 0; i < todo.size(); ++i) {
          for (uint64_t c : out[i].calls)
            if (addStart(c, FunctionSource::Call))
              fresh.push_back(c);
          for (uint64_t b : out[i].boundaries)
            if (addStart(b, FunctionSource::Prologue))
              fresh.push_back(b);
          for (uint64_t t : out[i].tailCalls)
            if (!insideFde(t) && addStart(t, FunctionSource::Jump))
              fresh.push_back(t);
          walks[todo[i]] = std::move(out[i]);
        }
        // Walks whose span holds a start found after their snapshot (code
        // taken in, or a jump across it that is a tail call now): again.
        if (!fresh.empty()) {
          std::vector<uint64_t> newer = fresh;
          std::sort(newer.begin(), newer.end());
          std::unordered_set<uint64_t> queued(fresh.begin(), fresh.end());
          for (auto &[a, w] : walks) {
            auto it = std::upper_bound(newer.begin(), newer.end(), a);
            if (it != newer.end() && *it < w.end && queued.insert(a).second)
              fresh.push_back(a);
          }
        }
        if (progress)
          progress->functions = unsigned(source.size());
      }
      todo = std::move(fresh);
    }
  };

  // Noreturn functions: no ret, no unresolved indirect jump, and every tail
  // call / fall-through goes to a noreturn function. Callers of new ones
  // are walked again (their paths end at the call). Repeats until stable.
  auto noReturnFixpoint = [&]() {
    for (int round = 0; round < 8 && !(cancel && cancel->load()); ++round) {
      std::vector<uint64_t> newly;
      {
        std::lock_guard<std::mutex> g(mu);
        std::set<uint64_t> cand;
        for (auto &[a, w] : walks)
          if (!w.returns && !w.unresolved && !w.truncated && !w.bad && !known.noReturn.count(a))
            cand.insert(a);
        // drop candidates that tail-call something that may return
        for (bool changed = true; changed;) {
          changed = false;
          for (auto it = cand.begin(); it != cand.end();) {
            const Walk &w = walks[*it];
            bool mayReturn = false;
            for (uint64_t t : w.tailCalls)
              if (!cand.count(t) && !known.noReturn.count(t) && !walker.callNoReturn(t, known))
                mayReturn = true;
            if (mayReturn) {
              it = cand.erase(it);
              changed = true;
            } else {
              ++it;
            }
          }
        }
        for (uint64_t a : cand) {
          known.noReturn.insert(a);
          newly.push_back(a);
        }
      }
      if (newly.empty())
        return;
      // callers of the new noreturn functions
      std::vector<uint64_t> again;
      {
        std::lock_guard<std::mutex> g(mu);
        std::unordered_set<uint64_t> nr(newly.begin(), newly.end());
        for (auto &[a, w] : walks)
          for (uint64_t c : w.calls)
            if (nr.count(c)) {
              again.push_back(a);
              break;
            }
      }
      rounds(again);
    }
  };

  // Covered code (all walks' ranges), sorted and merged.
  auto coverage = [&]() {
    std::vector<std::pair<uint64_t, uint64_t>> cov;
    std::lock_guard<std::mutex> g(mu);
    for (auto &[a, w] : walks)
      cov.insert(cov.end(), w.ranges.begin(), w.ranges.end());
    std::sort(cov.begin(), cov.end());
    std::vector<std::pair<uint64_t, uint64_t>> merged;
    for (auto &r : cov)
      if (!merged.empty() && r.first <= merged.back().second)
        merged.back().second = std::max(merged.back().second, r.second);
      else
        merged.push_back(r);
    return merged;
  };
  auto covered = [](const std::vector<std::pair<uint64_t, uint64_t>> &cov, uint64_t a) {
    auto it = std::upper_bound(cov.begin(), cov.end(), std::make_pair(a, UINT64_MAX));
    return it != cov.begin() && a < std::prev(it)->second;
  };

  // Validates candidates in parallel against the current coverage and adds
  // those that pass (in address order, each checked against the ones added
  // before it). Returns the accepted starts.
  auto validate = [&](std::vector<std::pair<uint64_t, FunctionSource>> cands, const std::map<uint64_t, unsigned> &refCount,
                      const std::set<uint64_t> &codeRefs, const std::set<uint64_t> &tableLike) {
    std::vector<uint64_t> accepted;
    if (cands.empty())
      return accepted;
    auto cov = coverage();
    Known snap;
    {
      std::lock_guard<std::mutex> g(mu);
      snap = known;
    }
    snap.sort();
    std::sort(cands.begin(), cands.end());
    cands.erase(std::unique(cands.begin(), cands.end(),
                            [](auto &x, auto &y) { return x.first == y.first; }),
                cands.end());
    std::vector<std::optional<Walk>> out(cands.size());
    std::vector<char> forced(cands.size(), 0);
    // instruction starts among the covered strong candidates
    std::unordered_set<uint64_t> insnStarts;
    {
      std::vector<uint64_t> probe;
      for (auto &c : cands)
        if (covered(cov, c.first))
          probe.push_back(c.first);
      std::sort(probe.begin(), probe.end());
      std::lock_guard<std::mutex> g(mu);
      if (!probe.empty())
        for (auto &[a, w] : walks) {
          if (w.insns.empty())
            continue;
          // from its lowest instruction: walks also jump backwards
          for (auto it = std::lower_bound(probe.begin(), probe.end(), w.insns.front());
               it != probe.end() && *it < w.end; ++it)
            if (std::binary_search(w.insns.begin(), w.insns.end(), *it))
              insnStarts.insert(*it);
        }
    }
    std::atomic<size_t> next{0};
    std::vector<std::thread> ts;
    for (unsigned t = 0; t < std::min<size_t>(threads, cands.size()); ++t)
      ts.emplace_back([&] {
        for (size_t i; (i = next++) < cands.size();) {
          if (cancel && cancel->load())
            return;
          uint64_t a = cands[i].first;
          if (snap.starts.count(a) || walker.paddingAt(a))
            continue;
          // A function taken by address in code (lea) that starts after a
          // ret/jmp: a neighbour's walk may have reached it by a shared
          // tail; only its own walk must be clean.
          // (also a real prologue right after a ret/jmp/padding that some
          // walk reached by a jump it did not know to be a tail call)
          const bool strong = (codeRefs.count(a) || walker.prologueScore(a) >= 3) && walker.afterFlowEnd(a);
          const bool inside = covered(cov, a);
          if (inside && !(strong && insnStarts.count(a)))
            continue;
          // inside known code, or taken by lea: accepted on a clean walk of
          // its own (no overlap or score test); others validate as usual
          if (inside || (strong && codeRefs.count(a))) {
            Walk w = walker.walk(a, snap);
            if (!w.bad && !w.truncated && w.instructions && (w.returns || !w.tailCalls.empty())) {
              out[i] = std::move(w);
              forced[i] = 1;
              continue;
            }
            if (inside)
              continue;
          }
          Walk w = walker.walk(a, snap, &cov);
          if (w.bad || w.truncated || w.instructions == 0)
            continue;
          // its code must not overlap known code (a label inside a function)
          bool overlap = false;
          for (auto &r : w.ranges) {
            auto it = std::upper_bound(cov.begin(), cov.end(), std::make_pair(r.first, UINT64_MAX));
            if (it != cov.begin() && r.first < std::prev(it)->second)
              overlap = true;
            if (it != cov.end() && it->first < r.second)
              overlap = true;
          }
          if (overlap)
            continue;
          // evidence: prologue, alignment, references
          int s = w.score;
          if ((img.arch() != BinaryImage::Arch::AArch64 && a % 16 == 0) || walker.afterFlowEnd(a))
            s += 1; // functions are aligned or follow a ret/jmp/padding (MSVC packs them)
          auto rc = refCount.find(a);
          if (rc != refCount.end())
            s += std::min(3u, rc->second);
          if (!w.returns && w.tailCalls.empty() && w.noRetCalls.empty() && !w.unresolved)
            s -= 2; // neither returns nor leaves: likely not code
          const int need = cands[i].second == FunctionSource::Pointer ? 2 : 3;
          if (s >= need)
            out[i] = std::move(w);
        }
      });
    for (auto &t : ts)
      t.join();
    // accept in address order, re-checking against the accepted ones
    std::vector<std::pair<uint64_t, uint64_t>> mine;
    std::lock_guard<std::mutex> g(mu);
    for (size_t i = 0; i < cands.size(); ++i) {
      if (!out[i])
        continue;
      if (forced[i]) { // taken by address after a flow end: no clash check
        if (addStart(cands[i].first, cands[i].second)) {
          walks[cands[i].first] = std::move(*out[i]);
          accepted.push_back(cands[i].first);
        }
        continue;
      }
      bool clash = false;
      for (auto &r : out[i]->ranges)
        for (auto &m : mine)
          if (r.first < m.second && m.first < r.second)
            clash = true;
      if (clash)
        continue;
      mine.insert(mine.end(), out[i]->ranges.begin(), out[i]->ranges.end());
      uint64_t a = cands[i].first;
      if (addStart(a, cands[i].second)) {
        walks[a] = std::move(*out[i]);
        accepted.push_back(a);
      }
    }
    if (progress)
      progress->functions = unsigned(source.size());
    return accepted;
  };

  // 1-3: closure from the seeds with the noreturn fixpoint.
  phase("call graph");
  {
    std::vector<uint64_t> todo;
    for (auto &[a, s] : source)
      todo.push_back(a);
    rounds(todo);
  }
  phase("noreturn");
  noReturnFixpoint();

  std::set<uint64_t> tableLikeAll; // data pointers next to near ones (jump tables?)
  // 4: candidates, until nothing new.
  for (int round = 0; round < 6 && !(cancel && cancel->load()); ++round) {
    std::vector<std::pair<uint64_t, FunctionSource>> cands;
    std::map<uint64_t, unsigned> refCount;
    std::set<uint64_t> codeRefs;
    std::set<uint64_t> &tableLike = tableLikeAll;
    if (opts.pointers) {
      phase("pointers");
      {
        std::lock_guard<std::mutex> g(mu);
        for (auto &[a, w] : walks)
        {
          for (uint64_t r : w.refs)
            ++refCount[r];
          codeRefs.insert(w.leaRefs.begin(), w.leaRefs.end());
        }
      }
      const unsigned ps = img.pointerBytes();
      for (const BinaryImage::Segment &seg : img.segments()) {
        if (seg.executable || seg.bytes.size() < ps)
          continue;
        auto slot = [&](size_t off) -> uint64_t {
          if (off + ps > seg.bytes.size())
            return 0;
          uint64_t v = 0;
          std::memcpy(&v, seg.bytes.data() + off, ps);
          return v && img.isExecutable(v) ? v : 0;
        };
        for (size_t off = (ps - seg.addr % ps) % ps; off + ps <= seg.bytes.size(); off += ps) {
          uint64_t v = slot(off);
          if (!v || !(v & 0xfff)) // not a size or flag that looks like one
            continue;
          ++refCount[v];
          // a neighbour slot into the same few hundred bytes: a jump table
          // (case labels), not function pointers
          auto near = [&](uint64_t u) { return u && u != v && (u > v ? u - v : v - u) < 0x400; };
          if ((off >= ps && near(slot(off - ps))) || near(slot(off + ps)))
            tableLike.insert(v);
        }
      }
      for (auto &[a, n] : refCount)
        cands.push_back({a, FunctionSource::Pointer});
    }
    // gaps first: a function's own prologue is better evidence than a
    // pointer into it (case labels in absolute jump tables)
    std::vector<uint64_t> accepted;
    if (opts.gaps) {
      phase("gaps");
      // gap starts after padding, in every executable segment
      auto cov = coverage();
      std::vector<std::pair<uint64_t, FunctionSource>> gapCands;
      for (const BinaryImage::Segment &seg : img.segments()) {
        if (!seg.executable)
          continue;
        uint64_t a = seg.addr, end = seg.addr + seg.bytes.size();
        auto it = std::upper_bound(cov.begin(), cov.end(), std::make_pair(a, UINT64_MAX));
        if (it != cov.begin() && a < std::prev(it)->second)
          a = std::prev(it)->second;
        while (a < end) {
          // the gap [a, next covered)
          auto nx = std::lower_bound(cov.begin(), cov.end(), std::make_pair(a, uint64_t(0)));
          uint64_t gapEnd = nx != cov.end() ? std::min(end, nx->first) : end;
          uint64_t p = a;
          for (unsigned pad; p < gapEnd && (pad = walker.paddingAt(p));)
            p += pad;
          // padding up to covered code: its first byte may be a function
          // a walk ran into
          if (p == gapEnd && p > a && nx != cov.end() && p == nx->first)
            gapCands.push_back({p, FunctionSource::Prologue});
          // after padding also the next 16-aligned address (an XFG type
          // hash sits in the 8 bytes before a function)
          if (!walker.isA64() && p % 16 && ((p + 15) & ~uint64_t(15)) < gapEnd)
            gapCands.push_back({(p + 15) & ~uint64_t(15), FunctionSource::Prologue});
          // the first non-padding byte, then (linear sweep) each address
          // after a flow-ending instruction and its padding
          for (uint64_t c = p; c < gapEnd;) {
            gapCands.push_back({c, FunctionSource::Prologue});
            uint64_t q = c;
            bool found = false;
            for (unsigned n = 0; q < gapEnd && n < 4096; ++n) {
              Insn in = dis.decode(img, q);
              if (in.kind == Insn::Kind::Invalid || in.length == 0) {
                q = (q + 16) & ~uint64_t(15); // data in the gap: resync aligned
                found = true;
                break;
              }
              q += in.length;
              if (in.endsFlow()) {
                for (unsigned pad; q < gapEnd && (pad = walker.paddingAt(q));)
                  q += pad;
                found = true;
                break;
              }
            }
            if (!found) // a long run without a flow end: go on from where it got
              q = (q + 15) & ~uint64_t(15);
            c = q;
          }
          if (nx == cov.end())
            break;
          a = std::max(nx->second, a + 1);
        }
      }
      accepted = validate(gapCands, refCount, codeRefs, tableLike);
    }
    {
      std::vector<uint64_t> more = validate(cands, refCount, codeRefs, tableLike);
      accepted.insert(accepted.end(), more.begin(), more.end());
    }
    if (accepted.empty())
      break;
    // their callees, and the noreturn fixpoint over the new walks
    phase("call graph");
    std::vector<uint64_t> todo;
    std::sort(accepted.begin(), accepted.end());
    {
      std::lock_guard<std::mutex> g(mu);
      for (uint64_t a : accepted) {
        const Walk &w = walks[a];
        for (uint64_t c : w.calls)
          if (addStart(c, FunctionSource::Call))
            todo.push_back(c);
        for (uint64_t t : w.tailCalls)
          if (!insideFde(t) && addStart(t, FunctionSource::Jump))
            todo.push_back(t);
        for (uint64_t b : w.boundaries)
          if (addStart(b, FunctionSource::Prologue))
            todo.push_back(b);
      }
      // functions whose walk took in an accepted start end there now
      std::unordered_set<uint64_t> acc(accepted.begin(), accepted.end()), queued(todo.begin(), todo.end());
      for (auto &[a, w] : walks)
        if (!acc.count(a)) {
          auto it = std::upper_bound(accepted.begin(), accepted.end(), a);
          if (it != accepted.end() && *it < w.end && queued.insert(a).second)
            todo.push_back(a);
        }
    }
    rounds(todo);
    phase("noreturn");
    noReturnFixpoint();
  }

  // Weak starts (prologues in gaps, tail-jump targets) that a trusted
  // function's walk reaches when it does not stop at them are part of that
  // function (shrink-wrapped prologues, labels): dropped.
  phase("prune");
  if (!(cancel && cancel->load())) {
    auto weak = [&](FunctionSource s, uint64_t a) {
      return s == FunctionSource::Prologue || s == FunctionSource::Jump ||
             (s == FunctionSource::Pointer && tableLikeAll.count(a));
    };
    std::vector<uint64_t> weakStarts;
    for (auto &[a, s] : source)
      if (weak(s, a))
        weakStarts.push_back(a);
    if (!weakStarts.empty()) {
      Known strong = known;
      for (uint64_t a : weakStarts)
        strong.starts.erase(a);
      strong.sort();
      std::vector<uint64_t> hosts;
      for (auto &[a, w] : walks) {
        if (weak(source[a], a))
          continue;
        auto it = std::upper_bound(weakStarts.begin(), weakStarts.end(), a);
        if (it != weakStarts.end() && *it < w.end + 0x1000) // a weak start in reach
          hosts.push_back(a);
      }
      std::vector<Walk> re(hosts.size());
      std::atomic<size_t> next{0};
      std::vector<std::thread> ts;
      for (unsigned t = 0; t < std::min<size_t>(threads, hosts.size()); ++t)
        ts.emplace_back([&] {
          for (size_t i; (i = next++) < hosts.size();)
            re[i] = walker.walk(hosts[i], strong);
        });
      for (auto &t : ts)
        t.join();
      std::set<uint64_t> drop;
      for (size_t i = 0; i < hosts.size(); ++i) {
        if (re[i].bad || re[i].truncated)
          continue;
        bool took = false;
        // A start the host reaches by a conditional branch or by falling
        // into it is the host's own code (a shrink-wrapped body, a label).
        // One it reaches only by jmp, right after a ret/jmp/padding, is a
        // function it tail-calls.
        std::unordered_set<uint64_t> cond(re[i].condTargets.begin(), re[i].condTargets.end());
        for (auto &r : re[i].ranges)
          for (auto it = std::lower_bound(weakStarts.begin(), weakStarts.end(), r.first);
               it != weakStarts.end() && *it < r.second; ++it)
            if (*it != hosts[i] && (cond.count(*it) || !walker.afterFlowEnd(*it))) {
              drop.insert(*it);
              took = true;
            }
        if (took)
          walks[hosts[i]] = std::move(re[i]);
      }
      for (uint64_t a : drop) {
        source.erase(a);
        walks.erase(a);
        known.starts.erase(a);
      }
    }
  }

  // Functions known only as call targets of code that a noreturn call now
  // cuts off are dropped: reachable again from the other sources.
  phase("results");
  std::set<uint64_t> live;
  {
    std::vector<uint64_t> stack;
    for (auto &[a, s] : source)
      if (s != FunctionSource::Call)
        stack.push_back(a);
    while (!stack.empty()) {
      uint64_t a = stack.back();
      stack.pop_back();
      if (!live.insert(a).second)
        continue;
      auto it = walks.find(a);
      if (it == walks.end())
        continue;
      for (uint64_t c : it->second.calls)
        if (source.count(c) && !live.count(c))
          stack.push_back(c);
      for (uint64_t c : it->second.tailCalls)
        if (source.count(c) && !live.count(c))
          stack.push_back(c);
    }
  }
  std::vector<DiscoveredFunction> out;
  for (auto &[a, s] : source) {
    if (!live.count(a))
      continue;
    DiscoveredFunction f;
    f.addr = a;
    f.source = s;
    if (auto it = walks.find(a); it != walks.end()) {
      f.end = it->second.end;
      f.instructions = it->second.instructions;
    } else {
      f.end = a;
    }
    f.noReturn = known.noReturn.count(a) != 0;
    out.push_back(f);
  }
  if (progress)
    progress->functions = unsigned(out.size());
  return out;
}
