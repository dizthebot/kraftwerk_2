//===- ObjectFlow.cpp - Classes of pointer fields and results -------------===//
//
// Kraftwerk™ © 2026 Peter Garba
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/ObjectFlow.h"

#include "kraftwerk/Service/CallSites.h"
#include "kraftwerk/Service/Disassembler.h"
#include "kraftwerk/Service/ObjectTypes.h"
#include "kraftwerk/Target/AArch64/Decoder.h"
#include "kraftwerk/Target/Common/Lifter.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCInstrDesc.h"
#include "llvm/Support/Endian.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <array>
#include <mutex>

using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

//===--- Values ------------------------------------------------------------===//

/// Where a value comes from, plus a constant.
struct Atom {
  enum Kind : uint8_t {
    Const, // the number `off`
    Stack, // the stack pointer at entry
    Arg,   // integer argument register `id` (state index) at entry
    Load,  // the pointer the instruction at `id` loads
    Call   // the result of the call at `id`
  } kind = Const;
  uint64_t id = 0;
  int64_t off = 0;
  auto key() const { return std::make_tuple(kind, id, off); }
  bool operator<(const Atom &o) const { return key() < o.key(); }
  bool operator==(const Atom &o) const { return key() == o.key(); }
};

/// One of a few atoms; nothing yet; or anything.
struct Val {
  static constexpr size_t kMax = 4;
  std::vector<Atom> atoms; // sorted
  bool any = false;
  static Val unknown() { return {{}, true}; }
  static Val of(Atom a) { return {{a}, false}; }
  bool join(const Val &o) {
    if (any)
      return false;
    if (o.any) {
      *this = unknown();
      return true;
    }
    bool changed = false;
    for (const Atom &a : o.atoms) {
      auto it = std::lower_bound(atoms.begin(), atoms.end(), a);
      if (it != atoms.end() && *it == a)
        continue;
      atoms.insert(it, a);
      changed = true;
    }
    if (atoms.size() > kMax)
      *this = unknown();
    return changed;
  }
  Val plus(int64_t k) const {
    Val v = *this;
    for (Atom &a : v.atoms)
      a.off += k;
    return v;
  }
  bool operator==(const Val &o) const { return any == o.any && atoms == o.atoms; }
};

/// What a function does with pointers.
struct Facts {
  struct Store {
    Val address, value;
    unsigned width = 0;
  };
  struct CallSite {
    std::optional<uint64_t> target;
    std::string name; // of an import, or the target's symbol
    Val pointer;      // the address an indirect one goes to
    Val self;         // the first argument
  };
  std::vector<Store> stores;
  std::map<uint64_t, Val> loads; // the addresses loaded from
  std::map<uint64_t, CallSite> calls;
  Val returns;
  bool complete = true;     // all code seen
  uint32_t read = 0;        // argument registers (state indices) read as they came in
  bool spillsFirst = false; // the first one is kept on the stack (-O0)
};

//===--- Instructions ------------------------------------------------------===//

constexpr unsigned kVec = 32, kRegs = 64; // general registers, then vectors

struct State {
  std::array<Val, kRegs> r;
  std::map<int64_t, Val> slots;   // stack memory by offset from the entry
  std::optional<int64_t> escaped; // others may write from here up
  bool join(const State &o) {
    bool changed = false;
    for (unsigned i = 0; i < kRegs; ++i)
      changed |= r[i].join(o.r[i]);
    for (auto it = slots.begin(); it != slots.end();) {
      auto x = o.slots.find(it->first);
      if (x == o.slots.end()) {
        it = slots.erase(it);
        changed = true;
      } else {
        changed |= it->second.join(x->second);
        ++it;
      }
    }
    if (o.escaped && (!escaped || *o.escaped < *escaped)) {
      escaped = o.escaped;
      changed = true;
    }
    return changed;
  }
};

class Reader {
public:
  Reader(const BinaryImage &image, const RttiInfo &rtti) : image(image), rtti(rtti) {
    a64 = image.arch() == BinaryImage::Arch::AArch64;
    win = image.isPE();
    sp = a64 ? 31 : 4;
    result = 0;
    first = a64 ? 0 : win ? 1 : 7;
    ZydisDecoderInit(&zdec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
  }
  std::shared_ptr<Facts> read(uint64_t entry);

private:
  const BinaryImage &image;
  const RttiInfo &rtti;
  bool a64, win;
  unsigned sp, result, first;
  ZydisDecoder zdec;
  Facts *facts = nullptr; // set in the last pass

  Val load(State &s, uint64_t at, const Val &address);
  void store(State &s, const Val &address, const Val &value, unsigned width);
  void clobber(State &s, int64_t from) { s.slots.erase(s.slots.lower_bound(from), s.slots.end()); }
  void escape(State &s, const Val &v) {
    for (const Atom &a : v.atoms)
      if (a.kind == Atom::Stack)
        s.escaped = std::min(s.escaped.value_or(a.off), a.off);
  }
  void call(State &s, uint64_t at, const Insn &in, const Val &pointer);
  void x86(State &s, uint64_t at, const Insn &in, Val &pointer);
  void arm(State &s, uint64_t at, Val &pointer);
  std::string nameOf(uint64_t target) const {
    if (auto t = image.importThunks().find(target); t != image.importThunks().end())
      return t->second;
    auto al = image.pltAliasMap().find(target);
    return image.symbolAt(al != image.pltAliasMap().end() ? al->second : target).value_or("");
  }
  bool noReturn(const Insn &in) const {
    std::string n;
    if (in.kind == Insn::Kind::Call && in.target)
      n = nameOf(*in.target);
    else if (in.kind == Insn::Kind::IndirectCall && in.memRef)
      n = image.importAt(*in.memRef).value_or("");
    return !n.empty() && common::isNoReturnImport(n);
  }
};

Val Reader::load(State &s, uint64_t at, const Val &address) {
  if (address.any || address.atoms.empty())
    return Val::unknown();
  Val out, from;
  for (const Atom &a : address.atoms) {
    if (a.kind == Atom::Stack) {
      auto it = s.slots.find(a.off);
      out.join(it == s.slots.end() ? Val::unknown() : it->second);
    } else if (a.kind == Atom::Const) {
      // The address of a vftable from the global offset table.
      llvm::ArrayRef<uint8_t> b = image.bytesAt(uint64_t(a.off));
      const uint64_t v = b.size() >= 8 ? llvm::support::endian::read64le(b.data()) : 0;
      out.join(v && rtti.tableAt.count(v + 16) ? Val::of({Atom::Const, 0, int64_t(v)})
                                               : Val::unknown());
    } else {
      from.join(Val::of(a));
    }
  }
  if (!from.atoms.empty()) {
    if (facts)
      facts->loads[at].join(from);
    out.join(Val::of({Atom::Load, at, 0}));
  }
  return out;
}

void Reader::store(State &s, const Val &address, const Val &value, unsigned width) {
  const bool one = address.atoms.size() == 1 && !address.any;
  bool other = address.any;
  for (const Atom &a : address.atoms) {
    if (a.kind != Atom::Stack) {
      other = true;
      continue;
    }
    // What lies under it goes.
    for (auto it = s.slots.lower_bound(a.off - 7); it != s.slots.end() && it->first < a.off + int64_t(width);)
      it = s.slots.erase(it);
    if (one && width == 8)
      s.slots[a.off] = value;
    if (facts && value == Val::of({Atom::Arg, first, 0}))
      facts->spillsFirst = true;
  }
  if (!other)
    return;
  escape(s, value);
  if (address.any && s.escaped)
    clobber(s, *s.escaped);
  if (facts && !address.any)
    facts->stores.push_back({address, value, width});
}

void Reader::call(State &s, uint64_t at, const Insn &in, const Val &pointer) {
  if (facts) {
    Facts::CallSite c;
    c.self = s.r[first];
    if (in.target) {
      auto al = image.pltAliasMap().find(*in.target);
      c.target = al != image.pltAliasMap().end() ? al->second : *in.target;
      c.name = nameOf(*in.target);
    } else if (in.memRef && image.importAt(*in.memRef)) {
      c.name = *image.importAt(*in.memRef);
    } else {
      c.pointer = pointer;
      if (pointer.any && in.kind == Insn::Kind::IndirectJump)
        facts->complete = false; // a jump table, not a call
    }
    facts->calls[at] = std::move(c);
  }
  const unsigned gprs = a64 ? 31 : 16;
  auto saved = [&](unsigned r) {
    if (a64)
      return r >= 19 && r <= 29;
    return r == 3 || r == 4 || r == 5 || r >= 12 || (win && (r == 6 || r == 7));
  };
  for (unsigned r = 0; r < gprs; ++r)
    if (!saved(r)) {
      escape(s, s.r[r]);
      s.r[r] = Val::unknown();
    }
  for (unsigned r = kVec; r < kRegs; ++r)
    s.r[r] = Val::unknown();
  if (s.escaped)
    clobber(s, *s.escaped);
  s.r[result] = Val::of({Atom::Call, at, 0});
}

int gpr(ZydisRegister r) {
  ZydisRegister f = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
  if (f >= ZYDIS_REGISTER_RAX && f <= ZYDIS_REGISTER_R15)
    return int(f - ZYDIS_REGISTER_RAX);
  if (f >= ZYDIS_REGISTER_ZMM0 && f <= ZYDIS_REGISTER_ZMM31)
    return int(kVec + (f - ZYDIS_REGISTER_ZMM0));
  return -1;
}

void Reader::x86(State &s, uint64_t at, const Insn &in, Val &pointer) {
  ZydisDecodedInstruction zi;
  ZydisDecodedOperand o[ZYDIS_MAX_OPERAND_COUNT];
  llvm::ArrayRef<uint8_t> bytes = image.bytesAt(at);
  if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&zdec, bytes.data(), bytes.size(), &zi, o)))
    return;
  auto address = [&](const ZydisDecodedOperand &m) -> Val {
    if (m.mem.segment == ZYDIS_REGISTER_FS || m.mem.segment == ZYDIS_REGISTER_GS ||
        m.mem.index != ZYDIS_REGISTER_NONE)
      return Val::unknown();
    const int64_t disp = m.mem.disp.value;
    if (m.mem.base == ZYDIS_REGISTER_RIP)
      return Val::of({Atom::Const, 0, int64_t(at + zi.length) + disp});
    if (m.mem.base == ZYDIS_REGISTER_NONE)
      return Val::of({Atom::Const, 0, disp});
    const int b = gpr(m.mem.base);
    return b < 0 ? Val::unknown() : s.r[b].plus(disp);
  };
  if (facts && zi.mnemonic != ZYDIS_MNEMONIC_PUSH) { // (that saves or aligns)
    const bool zeroes = (zi.mnemonic == ZYDIS_MNEMONIC_XOR || zi.mnemonic == ZYDIS_MNEMONIC_SUB) &&
                        o[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        o[0].type == ZYDIS_OPERAND_TYPE_REGISTER && o[0].reg.value == o[1].reg.value;
    auto reads = [&](ZydisRegister reg) {
      if (int r = reg == ZYDIS_REGISTER_NONE ? -1 : gpr(reg);
          r >= 0 && r < 16 && s.r[r] == Val::of({Atom::Arg, uint64_t(r), 0}))
        facts->read |= 1u << r;
    };
    for (unsigned i = 0; i < zi.operand_count; ++i) {
      if (o[i].type == ZYDIS_OPERAND_TYPE_MEMORY)
        reads(o[i].mem.base), reads(o[i].mem.index);
      else if (o[i].type == ZYDIS_OPERAND_TYPE_REGISTER && !zeroes &&
               (o[i].actions & ZYDIS_OPERAND_ACTION_MASK_READ))
        reads(o[i].reg.value);
    }
  }
  auto isReg = [&](unsigned i) { return o[i].type == ZYDIS_OPERAND_TYPE_REGISTER; };
  auto isMem = [&](unsigned i) { return o[i].type == ZYDIS_OPERAND_TYPE_MEMORY; };
  auto isImm = [&](unsigned i) { return o[i].type == ZYDIS_OPERAND_TYPE_IMMEDIATE; };
  auto get = [&](unsigned i) -> Val {
    if (isImm(i))
      return Val::of({Atom::Const, 0, o[i].imm.value.s});
    if (isMem(i))
      return o[i].size == 64 ? load(s, at, address(o[i])) : Val::unknown();
    const int r = isReg(i) ? gpr(o[i].reg.value) : -1;
    if (r < 0)
      return Val::unknown();
    // (Half a register: only a constant stays what it is.)
    if (o[i].size < 64 && !llvm::all_of(s.r[r].atoms, [](const Atom &a) { return a.kind == Atom::Const; }))
      return Val::unknown();
    return s.r[r];
  };
  auto set = [&](unsigned i, const Val &v) {
    if (int r = gpr(o[i].reg.value); r >= 0)
      s.r[r] = o[i].size >= 32 ? v : Val::unknown();
  };
  if (in.kind == Insn::Kind::IndirectCall || in.kind == Insn::Kind::IndirectJump) {
    pointer = get(0);
    return;
  }
  if (in.kind != Insn::Kind::Other)
    return;
  switch (zi.mnemonic) {
  case ZYDIS_MNEMONIC_MOV:
    if (isReg(0) && gpr(o[0].reg.value) >= 0) {
      set(0, get(1));
      return;
    }
    if (isMem(0)) {
      store(s, address(o[0]), get(1), o[0].size / 8);
      return;
    }
    break;
  case ZYDIS_MNEMONIC_LEA:
    set(0, o[0].size == 64 ? address(o[1]) : Val::unknown());
    return;
  case ZYDIS_MNEMONIC_ADD:
  case ZYDIS_MNEMONIC_SUB:
    if (isReg(0) && isImm(1) && o[0].size == 64) {
      const int64_t k = o[1].imm.value.s;
      set(0, get(0).plus(zi.mnemonic == ZYDIS_MNEMONIC_ADD ? k : -k));
      return;
    }
    if (zi.mnemonic == ZYDIS_MNEMONIC_ADD)
      break;
    [[fallthrough]];
  case ZYDIS_MNEMONIC_XOR:
    if (isReg(0) && isReg(1) && o[0].reg.value == o[1].reg.value) {
      set(0, Val::of({}));
      return;
    }
    break;
  case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR:
  case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR: {
    const unsigned n = zi.operand_count_visible;
    if (n >= 2 && isReg(n - 1) && isReg(n - 2) && o[n - 1].reg.value == o[n - 2].reg.value) {
      set(0, Val::of({}));
      return;
    }
    break;
  }
  case ZYDIS_MNEMONIC_MOVUPS: case ZYDIS_MNEMONIC_MOVAPS: case ZYDIS_MNEMONIC_MOVDQU:
  case ZYDIS_MNEMONIC_MOVDQA: case ZYDIS_MNEMONIC_MOVUPD: case ZYDIS_MNEMONIC_MOVAPD:
  case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVDQU:
  case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVUPD: case ZYDIS_MNEMONIC_VMOVAPD:
    if (isMem(0) && isReg(1)) { // (zero, or not known)
      const int r = gpr(o[1].reg.value);
      store(s, address(o[0]), r < 0 ? Val::unknown() : s.r[r], o[0].size / 8);
      return;
    }
    break;
  case ZYDIS_MNEMONIC_PUSH: {
    Val v = get(0);
    s.r[sp] = s.r[sp].plus(-8);
    store(s, s.r[sp], v, 8);
    return;
  }
  case ZYDIS_MNEMONIC_POP: {
    Val v = load(s, at, s.r[sp]);
    s.r[sp] = s.r[sp].plus(8);
    if (isReg(0))
      set(0, v);
    return;
  }
  case ZYDIS_MNEMONIC_LEAVE:
    s.r[sp] = s.r[5];
    s.r[5] = load(s, at, s.r[sp]);
    s.r[sp] = s.r[sp].plus(8);
    return;
  default:
    if (zi.meta.category == ZYDIS_CATEGORY_CMOV && isReg(0) && o[0].size == 64) {
      Val v = get(0);
      v.join(get(1));
      set(0, v);
      return;
    }
  }
  for (unsigned i = 0; i < zi.operand_count; ++i) {
    if (!(o[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
      continue;
    if (isMem(i)) {
      store(s, address(o[i]), Val::unknown(), o[i].size / 8);
      // An array on the stack.
      if (o[i].mem.index != ZYDIS_REGISTER_NONE && gpr(o[i].mem.base) >= 0)
        for (const Atom &a : s.r[gpr(o[i].mem.base)].atoms)
          if (a.kind == Atom::Stack)
            clobber(s, a.off + o[i].mem.disp.value);
    } else if (isReg(i) && gpr(o[i].reg.value) >= 0) {
      s.r[gpr(o[i].reg.value)] = Val::unknown();
    }
  }
}

void Reader::arm(State &s, uint64_t at, Val &pointer) {
  using RegRef = a64::RegRef;
  a64::Decoder &dec = a64::Decoder::get();
  llvm::MCInst mi;
  if (!dec.decode(image.bytesAt(at), at, mi))
    return;
  const llvm::MCInstrDesc &d = dec.desc(mi.getOpcode());
  llvm::StringRef n = dec.opcodeName(mi.getOpcode());
  auto reg = [&](unsigned i) -> int { // -1: none, -2: zero
    if (i >= mi.getNumOperands() || !mi.getOperand(i).isReg() || !mi.getOperand(i).getReg())
      return -1;
    RegRef r = dec.reg(mi.getOperand(i).getReg());
    switch (r.kind) {
    case RegRef::X: return int(r.idx);
    case RegRef::SP: return r.width == 64 ? 31 : -1;
    case RegRef::ZR: return -2;
    case RegRef::V: return int(kVec + r.idx);
    default: return -1;
    }
  };
  auto get = [&](unsigned i) {
    const int r = reg(i);
    return r == -2 ? Val::of({}) : r < 0 ? Val::unknown() : s.r[r];
  };
  auto set = [&](unsigned i, const Val &v) {
    if (int r = reg(i); r >= 0)
      s.r[r] = v;
  };
  auto imm = [&](unsigned i) -> int64_t {
    return i < mi.getNumOperands() && mi.getOperand(i).isImm() ? mi.getOperand(i).getImm() : 0;
  };
  if (d.isIndirectBranch() || (d.isCall() && !dec.branchTarget(mi, at))) {
    pointer = get(0);
    return;
  }
  if (d.isCall() || d.isBranch() || d.isReturn())
    return;
  if (n == "ORRXrs" && reg(1) == -2 && imm(3) == 0) {
    set(0, get(2));
    return;
  }
  if (n == "ADDXri" || n == "SUBXri") {
    const int64_t k = imm(2) << (imm(3) & 63);
    set(0, get(1).plus(n[0] == 'A' ? k : -k));
    return;
  }
  if ((n == "MOVZXi" || n == "MOVZWi")) {
    const Val v = Val::of({Atom::Const, 0, imm(1) << (imm(2) & 63)});
    if (n == "MOVZXi")
      set(0, v);
    else if (mi.getOperand(0).isReg()) {
      RegRef r = dec.reg(mi.getOperand(0).getReg());
      if (r.kind == RegRef::W)
        s.r[r.idx] = v;
    }
    return;
  }
  if (n == "ADR" || n == "ADRP") {
    auto a = dec.pcRelativeRef(mi, at);
    set(0, a ? Val::of({Atom::Const, 0, int64_t(*a)}) : Val::unknown());
    return;
  }
  if (n == "CSELXr") {
    Val v = get(1);
    v.join(get(2));
    set(0, v);
    return;
  }
  // Loads and stores of one or two registers, scaled, unscaled or with the
  // address written back (defined first, then the registers).
  struct Form { const char *name; bool load, pair, back, post; unsigned width, scale; };
  static constexpr Form forms[] = {
      {"LDRXui", true, false, false, false, 8, 8},   {"LDURXi", true, false, false, false, 8, 1},
      {"LDRXpre", true, false, true, false, 8, 1},   {"LDRXpost", true, false, true, true, 8, 1},
      {"LDPXi", true, true, false, false, 8, 8},     {"LDPXpre", true, true, true, false, 8, 8},
      {"LDPXpost", true, true, true, true, 8, 8},    {"STRXui", false, false, false, false, 8, 8},
      {"STURXi", false, false, false, false, 8, 1},  {"STRXpre", false, false, true, false, 8, 1},
      {"STRXpost", false, false, true, true, 8, 1},  {"STPXi", false, true, false, false, 8, 8},
      {"STPXpre", false, true, true, false, 8, 8},   {"STPXpost", false, true, true, true, 8, 8},
      {"STRQui", false, false, false, false, 16, 16}, {"STURQi", false, false, false, false, 16, 1},
      {"STPQi", false, true, false, false, 16, 16},  {"STRDui", false, false, false, false, 8, 8},
      {"STURDi", false, false, false, false, 8, 1},  {"STPDi", false, true, false, false, 8, 8},
      {"STRWui", false, false, false, false, 4, 4},  {"STURWi", false, false, false, false, 4, 1},
      {"STRHHui", false, false, false, false, 2, 2}, {"STURHHi", false, false, false, false, 2, 1},
      {"STRBBui", false, false, false, false, 1, 1}, {"STURBBi", false, false, false, false, 1, 1},
      {"STPWi", false, true, false, false, 4, 4}};
  for (const Form &f : forms) {
    if (n != f.name)
      continue;
    const unsigned t = f.back ? 1 : 0, base = t + (f.pair ? 2 : 1);
    const Val from = get(base);
    const Val there = f.post ? from : from.plus(imm(base + 1) * f.scale);
    if (f.load) {
      Val v0 = load(s, at, there), v1;
      if (f.pair) // (the second one with a key of its own)
        v1 = load(s, at + 1, there.plus(8));
      set(t, v0);
      if (f.pair)
        set(t + 1, v1);
    } else {
      Val v0 = f.width == 4 && reg(t) != -2 ? Val::unknown() : get(t);
      store(s, there, v0, f.width);
      if (f.pair)
        store(s, there.plus(f.width), f.width == 4 && reg(t + 1) != -2 ? Val::unknown() : get(t + 1),
              f.width);
    }
    if (f.back)
      set(base, from.plus(imm(base + 1) * f.scale));
    return;
  }
  const bool zeroVector = n.starts_with("MOVI") && imm(mi.getNumOperands() - 1) == 0 &&
                          mi.getNumOperands() == 2;
  if (d.mayStore() && s.escaped)
    clobber(s, *s.escaped);
  for (unsigned i = 0; i < mi.getNumOperands() && i < d.getNumDefs(); ++i) {
    if (!mi.getOperand(i).isReg() || !mi.getOperand(i).getReg())
      continue;
    RegRef r = dec.reg(mi.getOperand(i).getReg());
    auto forget = [&](unsigned k) {
      if (k < kRegs)
        s.r[k] = Val::unknown();
    };
    switch (r.kind) {
    case RegRef::X:
    case RegRef::W: forget(r.idx); break;
    case RegRef::XPair:
    case RegRef::WPair: forget(r.idx), forget(r.idx + 1); break;
    case RegRef::SP: forget(31); break;
    case RegRef::V: s.r[kVec + r.idx] = zeroVector ? Val::of({}) : Val::unknown(); break;
    case RegRef::VTuple:
      for (unsigned k = 0; k < r.count; ++k)
        forget(kVec + (r.idx + k) % 32);
      break;
    default: break;
    }
  }
}

std::shared_ptr<Facts> Reader::read(uint64_t entry) {
  using Kind = Insn::Kind;
  auto out = std::make_shared<Facts>();
  constexpr size_t kMaxInsns = 6000;
  const auto &starts = image.functions();
  auto otherFunction = [&](uint64_t a) {
    return a != entry && std::binary_search(starts.begin(), starts.end(), a);
  };
  static thread_local Disassembler dis;
  struct Node {
    Insn in;
    std::vector<uint64_t> next;
    bool leader = false, tail = false;
  };
  std::map<uint64_t, Node> nodes;
  std::vector<uint64_t> work{entry};
  while (!work.empty()) {
    uint64_t a = work.back();
    work.pop_back();
    if (nodes.count(a))
      continue;
    if (nodes.size() >= kMaxInsns) {
      out->complete = false;
      return out;
    }
    Node &n = nodes[a];
    n.in = dis.decode(image, a);
    if (n.in.kind == Kind::Invalid) {
      out->complete = false;
      continue;
    }
    auto go = [&](uint64_t t) {
      n.next.push_back(t);
      work.push_back(t);
    };
    if ((n.in.kind == Kind::Jump || n.in.kind == Kind::CondJump) && n.in.target) {
      if (otherFunction(*n.in.target) || !image.isExecutable(*n.in.target))
        n.tail = true;
      else
        go(*n.in.target);
    } else if (n.in.kind == Kind::IndirectJump) {
      n.tail = true;
    }
    // (The next function after a call: it never returns.)
    if (!n.in.endsFlow() && !noReturn(n.in) && !otherFunction(a + n.in.length))
      go(a + n.in.length);
  }
  nodes[entry].leader = true;
  std::map<uint64_t, unsigned> preds;
  for (auto &[a, n] : nodes)
    for (uint64_t t : n.next) {
      ++preds[t];
      nodes[t].leader |= n.next.size() > 1 || t != a + n.in.length;
    }
  for (auto &[a, k] : preds)
    nodes[a].leader |= k > 1;

  auto step = [&](State &s, uint64_t a, const Node &n) {
    const Insn &in = n.in;
    Val pointer = Val::unknown();
    if (a64)
      arm(s, a, pointer);
    else
      x86(s, a, in, pointer);
    if (in.kind == Kind::Call || in.kind == Kind::IndirectCall) {
      call(s, a, in, pointer);
    } else if (n.tail) {
      State t = s; // (a conditional one goes on without it)
      call(t, a, in, pointer);
      if (facts)
        facts->returns.join(t.r[result]);
    } else if (in.kind == Kind::Ret && facts) {
      facts->returns.join(s.r[result]);
    }
  };

  std::map<uint64_t, State> before;
  State &init = before[entry];
  for (Val &v : init.r)
    v = Val::unknown();
  init.r[sp] = Val::of({Atom::Stack, 0, 0});
  static constexpr unsigned sysv[] = {7, 6, 2, 1, 8, 9}, w64[] = {1, 2, 8, 9};
  if (a64)
    for (unsigned r = 0; r < 8; ++r)
      init.r[r] = Val::of({Atom::Arg, r, 0});
  else
    for (unsigned r : win ? llvm::ArrayRef<unsigned>(w64) : llvm::ArrayRef<unsigned>(sysv))
      init.r[r] = Val::of({Atom::Arg, r, 0});

  auto run = [&](uint64_t block, llvm::function_ref<void(uint64_t, const State &)> edge) {
    State s = before[block];
    for (uint64_t a = block;;) {
      const Node &n = nodes[a];
      if (n.in.kind == Kind::Invalid)
        return;
      step(s, a, n);
      if (n.next.size() == 1 && !nodes[n.next[0]].leader) {
        a = n.next[0];
        continue;
      }
      for (uint64_t t : n.next)
        edge(t, s);
      return;
    }
  };
  std::set<uint64_t> todo{entry};
  for (size_t rounds = 0; !todo.empty(); ++rounds) {
    if (rounds > 40 * nodes.size() + 1000) {
      out->complete = false;
      return out;
    }
    uint64_t b = *todo.begin();
    todo.erase(todo.begin());
    run(b, [&](uint64_t t, const State &s) {
      auto [it, isNew] = before.try_emplace(t, s);
      if (isNew || it->second.join(s))
        todo.insert(t);
    });
  }
  facts = out.get();
  std::vector<uint64_t> blocks;
  for (auto &[b, s] : before)
    blocks.push_back(b);
  for (uint64_t b : blocks)
    run(b, [](uint64_t, const State &) {});
  facts = nullptr;
  return out;
}

//===--- Kept with the image -----------------------------------------------===//

struct FlowCache {
  std::vector<std::vector<uint64_t>> functions; // per class: may store its fields
};

struct FactsCache {
  std::mutex mu;
  std::map<uint64_t, std::shared_ptr<const Facts>> facts;
  std::map<uint64_t, bool> byAddress; // returnsClassByAddress
};

FactsCache &factsCache(const BinaryImage &image) {
  return *image.analysis<FactsCache>([] { return std::make_shared<FactsCache>(); });
}

std::shared_ptr<const Facts> factsOf(const BinaryImage &image, uint64_t addr) {
  FactsCache &c = factsCache(image);
  {
    std::lock_guard<std::mutex> g(c.mu);
    if (auto it = c.facts.find(addr); it != c.facts.end())
      return it->second;
  }
  std::shared_ptr<const Facts> f = Reader(image, *rttiInfo(image)).read(addr);
  std::lock_guard<std::mutex> g(c.mu);
  return c.facts.emplace(addr, f).first->second;
}

bool covered(const BinaryImage &image) {
  return image.arch() == BinaryImage::Arch::X86_64 || image.arch() == BinaryImage::Arch::AArch64;
}

/// Functions with a class: its methods by name and by vtable, and code that
/// uses the address of one of its vftables.
std::shared_ptr<FlowCache> indexFunctions(const BinaryImage &image) {
  auto out = std::make_shared<FlowCache>();
  std::shared_ptr<const RttiInfo> info = rttiInfo(image);
  const RttiInfo &rtti = *info;
  out->functions.resize(rtti.classes.size());
  if (rtti.classes.empty() || !covered(image))
    return out;
  std::vector<std::pair<size_t, uint64_t>> found;
  for (auto &[fn, slots] : rtti.slotsOf)
    if (auto c = rtti.classOfMethod(fn))
      found.push_back({*c, fn});
  for (auto &[addr, name] : image.symbolList()) {
    llvm::StringRef n = name;
    if ((n.starts_with("_ZN") || n.starts_with("?")) && image.isExecutable(addr))
      if (auto c = classOfThis(image, rtti, addr, false))
        found.push_back({*c, addr});
  }

  // References to vftables: their address, or of a slot holding that of the
  // vtable (the global offset table).
  llvm::DenseMap<uint64_t, size_t> places;
  for (auto &[t, c] : rtti.tableAt) {
    places[t] = c.first;
    if (!image.isPE())
      places[t - 16] = c.first; // (the symbol, before the slots)
  }
  for (const BinaryImage::Segment &sg : image.segments()) {
    if (sg.executable || image.isPE() || sg.bytes.size() > (64u << 20))
      continue;
    llvm::StringRef name = sg.name;
    if (!name.contains("got") && !name.contains("relro") && !name.empty() && name.starts_with(".") )
      continue;
    for (size_t i = (8 - sg.addr % 8) % 8; i + 8 <= sg.bytes.size(); i += 8) {
      const uint64_t v = llvm::support::endian::read64le(sg.bytes.data() + i);
      if (auto t = rtti.tableAt.find(v + 16); v && t != rtti.tableAt.end())
        places.try_emplace(sg.addr + i, t->second.first);
    }
  }
  // The function around a reference: from the nearest known start, and from
  // the nearest target of a call (functions of a stripped file).
  std::vector<uint64_t> targets;
  std::vector<std::pair<uint64_t, size_t>> references;
  auto refer = [&](uint64_t at, uint64_t to) {
    if (auto p = places.find(to); p != places.end())
      references.push_back({at, p->second});
  };
  uint64_t low = ~0ull, high = 0;
  for (auto &p : places)
    low = std::min(low, p.first), high = std::max(high, p.first);
  constexpr size_t kMaxCode = 256u << 20;
  for (const BinaryImage::Segment &sg : image.segments()) {
    if (!sg.executable || sg.bytes.size() > kMaxCode)
      continue;
    const uint8_t *b = sg.bytes.data();
    const size_t n = sg.bytes.size();
    using llvm::support::endian::read32le;
    if (image.arch() == BinaryImage::Arch::X86_64) {
      for (size_t i = 0; i + 4 <= n; ++i) {
        const uint64_t t = sg.addr + i + 4 + int64_t(int32_t(read32le(b + i)));
        if (t >= low && t <= high)
          refer(sg.addr + i, t);
        if (i && b[i - 1] == 0xe8 && image.isExecutable(t))
          targets.push_back(t);
      }
      continue;
    }
    for (size_t i = (4 - sg.addr % 4) % 4; i + 4 <= n; i += 4) {
      const uint32_t w = read32le(b + i);
      if ((w & 0xfc000000) == 0x94000000) // bl
        targets.push_back(sg.addr + i + llvm::SignExtend64<28>(uint64_t(w & 0x3ffffff) << 2));
      if ((w & 0x9f000000) != 0x90000000) // adrp
        continue;
      const uint64_t a = sg.addr + i;
      const int64_t pages = llvm::SignExtend64<21>((w >> 5 & 0x7ffff) << 2 | (w >> 29 & 3));
      const uint64_t page = (a & ~0xfffull) + uint64_t(pages << 12);
      if (page + 0x8000 < low || page > high)
        continue;
      const unsigned rd = w & 31;
      for (size_t j = i + 4; j + 4 <= n && j <= i + 64; j += 4) {
        const uint32_t x = read32le(b + j);
        if ((x >> 5 & 31) == rd && (x & 0xffc00000) == 0x91000000) // add x, rd, #imm
          refer(a, page + (x >> 10 & 0xfff));
        else if ((x >> 5 & 31) == rd && (x & 0xffc00000) == 0xf9400000) // ldr x, [rd, #imm]
          refer(a, page + (x >> 10 & 0xfff) * 8);
        else
          continue;
        break;
      }
    }
  }
  llvm::sort(targets);
  for (auto &[at, c] : references)
    for (const std::vector<uint64_t> *starts : {&image.functions(), &std::as_const(targets)}) {
      auto f = std::upper_bound(starts->begin(), starts->end(), at);
      if (f != starts->begin())
        found.push_back({c, *std::prev(f)});
    }
  llvm::sort(found);
  found.erase(std::unique(found.begin(), found.end()), found.end());
  for (auto &[c, fn] : found)
    out->functions[c].push_back(fn);
  return out;
}

} // namespace

bool service::isAllocator(llvm::StringRef n) {
  return n.starts_with("operator new") || n.starts_with("_Znw") || n.starts_with("??2@") ||
         n.contains("!??2@") || n == "malloc" || n.ends_with("!malloc");
}

std::optional<size_t> service::constructedClass(const BinaryImage &image, const RttiInfo &rtti,
                                                uint64_t a) {
  static thread_local Disassembler dis;
  std::optional<size_t> best;
  for (unsigned k = 0; k < 64; ++k) {
    Insn in = dis.decode(image, a);
    if (in.kind == Insn::Kind::Invalid || in.endsFlow())
      break;
    for (std::optional<uint64_t> r : {in.memRef, in.absRef})
      if (r)
        if (auto t = rtti.tableAt.find(*r); t != rtti.tableAt.end()) {
          const auto [c, vi] = t->second;
          if (rtti.classes[c].vtables[vi].offset)
            continue;
          if (best && !rtti.isA(c, *best) && !rtti.isA(*best, c))
            return std::nullopt;
          if (!best || rtti.isA(c, *best))
            best = c;
        }
    a += in.length;
  }
  return best;
}

/// Whether a type in a mangled name is a class, or an enumeration, by value.
static bool namesType(llvm::StringRef t) {
  t = t.trim();
  t.consume_front("const ");
  if (t.empty() || t.ends_with("*") || t.ends_with("&") || t.ends_with(")") || t.ends_with("]"))
    return false;
  for (llvm::StringRef k : {"unsigned", "signed", "char", "short", "int", "long", "bool", "float",
                            "double", "void", "wchar_t", "char8_t", "char16_t", "char32_t",
                            "__int128", "std::nullptr_t", "decltype(nullptr)"})
    if (t == k || t.starts_with((k + " ").str()))
      return false;
  return true;
}

bool service::returnsClassByAddress(const BinaryImage &image, const Prototype &proto,
                                    llvm::StringRef symbol, std::optional<uint64_t> addr) {
  if (image.arch() != BinaryImage::Arch::X86_64 || image.isPE() || !symbol.starts_with("_Z") ||
      proto.hiddenReturn || proto.variadic || symbol.contains('.') ||
      !(proto.retUnknown || namesType(proto.ret.spelling)) || isConstructor(symbol))
    return false;
  // The integer registers the declared parameters take. The address of the
  // result comes before them: one more is used.
  static constexpr unsigned regs[] = {7, 6, 2, 1, 8, 9};
  unsigned ints = 0;
  bool wide = false; // a class by value may take two
  for (auto &[name, t] : proto.params) {
    ints += t.cls != CType::FP;
    wide |= name != "this" && (namesType(t.spelling) || llvm::StringRef(t.spelling).contains("__int128"));
  }
  if (!addr) // an import: what its callers pass
    return !wide && ints < 6 &&
           importSiteArguments(image, symbol.str(), x86::Convention::SysV).intArgs == ints + 1;

  FactsCache &c = factsCache(image);
  {
    std::lock_guard<std::mutex> g(c.mu);
    if (auto it = c.byAddress.find(*addr); it != c.byAddress.end())
      return it->second;
  }
  static thread_local std::vector<uint64_t> active; // (functions that call each other)
  if (active.size() > 8 || llvm::is_contained(active, *addr) || !image.isExecutable(*addr))
    return false;
  const std::shared_ptr<const Facts> f = factsOf(image, *addr);
  const Val first = Val::of({Atom::Arg, regs[0], 0});
  // Every way returns the first argument, or what a function that got it as
  // its own result's address returns.
  bool all = !f->returns.any && !f->returns.atoms.empty(), passed = false;
  active.push_back(*addr);
  for (const Atom &a : f->returns.atoms) {
    if (Val::of(a) == first)
      continue;
    auto it = a.kind == Atom::Call && !a.off ? f->calls.find(a.id) : f->calls.end();
    if (it == f->calls.end() || !(it->second.self == first)) {
      all = false;
      break;
    }
    const Facts::CallSite &call = it->second;
    std::optional<Prototype> p;
    if (call.target && !image.importThunks().count(*call.target))
      p = declaredPrototype(image, *call.target);
    else
      p = importPrototype(image, call.name);
    if (!p || !(p->hiddenReturn || (p->ret.cls == CType::Record && p->ret.size > 16))) {
      all = false;
      break;
    }
    passed = true;
  }
  active.pop_back();
  // (With a class by value among the parameters only a const method is clear:
  // those hardly return `this`.)
  const bool oneMore = ints < 6 && (f->read >> regs[ints] & 1) &&
                       (ints >= 5 || !(f->read >> regs[ints + 1] & 1) || symbol.starts_with("_ZNK")) &&
                       (!wide || symbol.starts_with("_ZNK"));
  const bool out = all && (passed || oneMore);
  if (active.empty()) {
    std::lock_guard<std::mutex> g(c.mu);
    c.byAddress[*addr] = out;
  }
  return out;
}

std::optional<uint32_t> service::argumentRegistersRead(const BinaryImage &image, uint64_t addr) {
  if ((image.arch() != BinaryImage::Arch::X86_64 && image.arch() != BinaryImage::Arch::AArch64) ||
      !image.isExecutable(addr))
    return std::nullopt;
  auto f = factsOf(image, addr);
  return f->complete ? std::optional(f->read) : std::nullopt;
}

//===--- Classes -----------------------------------------------------------===//

namespace {
/// What a value is: an object, a null pointer, something being looked at
/// already (a field copied from itself), or not known.
struct Found {
  enum Kind { Unknown, Null, Pending, Object } kind = Unknown;
  KnownClass known;
};
} // namespace

struct ObjectFlow::Impl {
  const BinaryImage &image;
  std::shared_ptr<const RttiInfo> info;
  const RttiInfo &rtti;
  std::shared_ptr<FlowCache> cache;
  const PrototypeDB &db;
  std::map<std::pair<size_t, int64_t>, Found> fields;
  std::map<uint64_t, Found> results;
  struct Function {
    std::shared_ptr<const Facts> facts;
    std::map<unsigned, size_t> args;
    bool sureArgs = false;   // no guess whether there is a `this`
    bool resultArea = false; // the first argument may be where a class goes
  };
  std::map<uint64_t, Function> functions;
  unsigned depth = 0;
  size_t budget = 600; // functions read for one lift
  static constexpr unsigned kMaxDepth = 8;

  explicit Impl(const BinaryImage &image)
      : image(image), info(rttiInfo(image)), rtti(*info), db(PrototypeDB::forImage(image)) {}

  unsigned firstArg() const {
    return image.arch() == BinaryImage::Arch::AArch64 ? 0 : image.isPE() ? 1 : 7;
  }

  FlowCache &index() {
    if (!cache)
      cache = image.analysis<FlowCache>([&] { return indexFunctions(image); });
    return *cache;
  }

  const Function *function(uint64_t addr) {
    if (auto it = functions.find(addr); it != functions.end())
      return it->second.facts ? &it->second : nullptr;
    Function &f = functions[addr];
    if (!covered(image) || !image.isExecutable(addr) || image.importThunks().count(addr) || !budget)
      return nullptr;
    --budget;
    f.facts = factsOf(image, addr);
    f.args = declaredArgumentClasses(image, addr);
    auto proto = declaredPrototype(image, addr);
    const std::string sym = image.symbolAt(addr).value_or("");
    const bool guessed = proto && proto->retUnknown;
    f.sureArgs = !guessed || classOfThis(image, rtti, addr, true).has_value();
    if (proto && proto->hiddenReturn) {
      f.resultArea = true; // (`this` is not the first argument then)
    } else if ((!proto || guessed) && image.arch() == BinaryImage::Arch::X86_64 && !image.isPE() &&
               f.facts->returns == Val::of({Atom::Arg, firstArg(), 0}) && !isConstructor(sym) &&
               !(proto && f.facts->spillsFirst)) {
      // It may be so (a method that does not use its last parameter), or it
      // returns `this`. (Unoptimized code without a result leaves `this` in
      // rax as well, but there all parameters show.)
      f.resultArea = true;
      f.args.clear();
      f.sureArgs = false;
    }
    return &f;
  }

  /// `cls`, or its base whose part of the object starts there.
  std::optional<size_t> partAt(size_t cls, int64_t off) const {
    if (!off)
      return cls;
    std::optional<size_t> best;
    for (const RttiInfo::Ancestor &a : rtti.ancestors[cls])
      if (a.offset && int64_t(*a.offset) == off && (!best || rtti.isA(a.cls, *best)))
        best = a.cls;
    return best;
  }

  /// The nearest class both are, at the same address.
  std::optional<size_t> common(size_t a, size_t b) const {
    auto at0 = [&](size_t cls, size_t base) {
      return cls == base || llvm::any_of(rtti.ancestors[cls], [&](const RttiInfo::Ancestor &x) {
               return x.cls == base && x.offset && !*x.offset;
             });
    };
    if (at0(a, b))
      return b;
    std::optional<size_t> best;
    auto consider = [&](size_t c) {
      if (at0(b, c) && (!best || rtti.isA(c, *best)))
        best = c;
    };
    consider(a);
    for (const RttiInfo::Ancestor &x : rtti.ancestors[a])
      if (x.offset && !*x.offset)
        consider(x.cls);
    return best;
  }

  Found merge(llvm::ArrayRef<Found> all) const {
    Found out{Found::Null, {}};
    bool pending = false;
    for (const Found &f : all) {
      if (f.kind == Found::Unknown)
        return {};
      if (f.kind == Found::Pending)
        pending = true;
      if (f.kind != Found::Object)
        continue;
      if (out.kind != Found::Object) {
        out = f;
        continue;
      }
      auto c = common(out.known.cls, f.known.cls);
      if (!c)
        return {};
      out.known.exact &= f.known.exact && out.known.cls == f.known.cls;
      out.known.sure &= f.known.sure;
      out.known.cls = *c;
    }
    if (pending) {
      if (out.kind == Found::Null)
        out.kind = Found::Pending;
      out.known.sure = out.known.exact = false;
    }
    return out;
  }

  /// The class the function itself gives the object at `origin`: the vftables
  /// it stores there, the constructors it calls. `clean`: no other function
  /// of the image had it.
  std::optional<size_t> madeIn(const Function &f, Atom origin, bool &clean) {
    std::optional<size_t> best;
    bool conflict = false;
    auto add = [&](size_t c) {
      if (best && !rtti.isA(c, *best) && !rtti.isA(*best, c))
        conflict = true;
      if (!best || rtti.isA(c, *best))
        best = c;
    };
    const Val self = Val::of(origin);
    clean = true;
    for (const Facts::Store &st : f.facts->stores)
      if (st.address == self && st.width == 8 && !st.value.any && st.value.atoms.size() == 1 &&
          st.value.atoms[0].kind == Atom::Const)
        if (auto t = rtti.tableAt.find(uint64_t(st.value.atoms[0].off));
            t != rtti.tableAt.end() && !rtti.classes[t->second.first].vtables[t->second.second].offset)
          add(t->second.first);
    if (origin.kind != Atom::Call)
      return conflict ? std::nullopt : best;
    for (auto &[at, c] : f.facts->calls) {
      if (!(c.self == self) || !c.target || !image.isExecutable(*c.target) ||
          image.importThunks().count(*c.target))
        continue;
      if (auto cls = classOfThis(image, rtti, *c.target, true))
        add(*cls);
      else if (auto made = constructedClass(image, rtti, *c.target))
        add(*made);
      else
        clean = false;
    }
    return conflict ? std::nullopt : best;
  }

  Found resolve(const Function &f, const Atom &a) {
    auto object = [&](KnownClass k) -> Found {
      if (!a.off)
        return {Found::Object, k};
      auto part = partAt(k.cls, a.off);
      return part ? Found{Found::Object, {*part, k.sure, false}} : Found{};
    };
    switch (a.kind) {
    case Atom::Const:
      return {a.off ? Found::Unknown : Found::Null, {}};
    case Atom::Stack:
      return {};
    case Atom::Arg: {
      if (auto it = f.args.find(unsigned(a.id)); it != f.args.end())
        return object({it->second, f.sureArgs, false});
      if (a.id != firstArg())
        return {};
      bool clean;
      auto c = madeIn(f, {a.kind, a.id, 0}, clean);
      return c ? object({*c, true, false}) : Found{};
    }
    case Atom::Load: {
      auto from = f.facts->loads.find(a.id);
      if (from == f.facts->loads.end())
        return {};
      Found r = resolveAll(from->second, [&](const Atom &b) -> Found {
        Found o = resolve(f, {b.kind, b.id, 0});
        if (o.kind == Found::Object)
          return field(o.known.cls, b.off, o.known.sure);
        // (Through a null pointer: not this way.)
        return o.kind == Found::Pending ? o : Found{};
      });
      return r.kind == Found::Object ? object(r.known) : a.off ? Found{} : r;
    }
    case Atom::Call: {
      auto it = f.facts->calls.find(a.id);
      if (it == f.facts->calls.end())
        return {};
      const Facts::CallSite &c = it->second;
      if (isAllocator(c.name)) {
        bool clean;
        auto cls = madeIn(f, {a.kind, a.id, 0}, clean);
        return cls ? object({*cls, true, clean}) : Found{};
      }
      Found r;
      bool sure = true;
      if (c.target)
        r = result(*c.target);
      else if (std::vector<uint64_t> fns = virtualTargets(f, c, sure); !fns.empty())
        r = resultOf(fns);
      r.known.sure &= sure;
      // An allocator without a name: what is made of its result.
      if (r.kind != Found::Object) {
        bool clean;
        if (auto cls = madeIn(f, {a.kind, a.id, 0}, clean))
          return object({*cls, true, false});
      }
      return r.kind == Found::Object ? object(r.known) : a.off ? Found{} : r;
    }
    }
    return {};
  }

  template <typename F> Found resolveAll(const Val &v, F &&each) {
    if (v.any || v.atoms.empty() || depth >= kMaxDepth)
      return {};
    ++depth;
    std::vector<Found> all;
    for (const Atom &a : v.atoms) {
      all.push_back(each(a));
      if (all.back().kind == Found::Unknown)
        break;
    }
    --depth;
    return merge(all);
  }

  /// load(load(object + sub) + slot)
  std::vector<uint64_t> virtualTargets(const Function &f, const Facts::CallSite &c, bool &sure) {
    auto loadedFrom = [&](const Val &v) -> const Atom * {
      if (v.any || v.atoms.size() != 1 || v.atoms[0].kind != Atom::Load || v.atoms[0].off)
        return nullptr;
      auto it = f.facts->loads.find(v.atoms[0].id);
      return it != f.facts->loads.end() && !it->second.any && it->second.atoms.size() == 1
                 ? &it->second.atoms[0]
                 : nullptr;
    };
    const Atom *slot = loadedFrom(c.pointer);
    if (!slot || slot->kind != Atom::Load || slot->off < 0 || slot->off % 8)
      return {};
    const Atom *object = loadedFrom(Val::of({slot->kind, slot->id, 0}));
    if (!object || object->off < 0 || !(c.self == Val::of(*object)) || depth >= kMaxDepth)
      return {};
    ++depth;
    Found o = resolve(f, {object->kind, object->id, 0});
    --depth;
    if (o.kind != Found::Object)
      return {};
    sure = o.known.sure;
    return rtti.targets(o.known.cls, uint32_t(object->off), unsigned(slot->off / 8), o.known.exact);
  }

  /// What the declared type of the field says: a class, that it is something
  /// else (Unknown), or nothing (nullopt).
  std::optional<Found> declaredField(size_t cls, int64_t offset) const {
    const RecordType *r = db.record(rtti.classes[cls].name);
    if (!r)
      return std::nullopt;
    for (const RecordField &f : r->fields)
      if (f.bitOffset == offset * 8 && !f.count) {
        if (!f.type.pointer && !llvm::StringRef(f.type.spelling).trim().ends_with("*") &&
            f.type.cls == CType::Record)
          continue; // its members come behind it
        if (auto c = classOfType(rtti, f.type.spelling))
          return Found{Found::Object, {*c, true, false}};
        return Found{};
      }
    return std::nullopt;
  }

  Found field(size_t cls, int64_t offset, bool sureObject) {
    Found f = field(cls, offset);
    f.known.sure &= sureObject;
    return f;
  }

  Found field(size_t cls, int64_t offset) {
    if (offset <= 0)
      return {};
    auto [it, isNew] = fields.try_emplace({cls, offset}, Found{Found::Pending, {}});
    if (!isNew)
      return it->second;
    Found out;
    if (auto d = declaredField(cls, offset))
      out = *d;
    else if (covered(image) && depth < kMaxDepth)
      out = storedIn(cls, offset);
    out.known.exact = false;
    if (out.kind != Found::Object)
      out.kind = Found::Unknown;
    return it->second = out;
  }

  /// All of what is stored into the field by the functions that belong to it.
  Found storedIn(size_t cls, int64_t offset) {
    constexpr size_t kMaxFunctions = 200;
    std::vector<uint64_t> fns;
    auto take = [&](size_t c) {
      for (uint64_t fn : index().functions[c])
        if (fns.size() < kMaxFunctions && !llvm::is_contained(fns, fn))
          fns.push_back(fn);
    };
    take(cls);
    for (const RttiInfo::Ancestor &a : rtti.ancestors[cls])
      take(a.cls);
    for (size_t d : rtti.derived[cls])
      take(d);
    std::vector<Found> all;
    ++depth;
    for (uint64_t fn : fns) {
      const Function *f = function(fn);
      if (!f)
        continue;
      for (const Facts::Store &st : f->facts->stores)
        for (const Atom &a : st.address.atoms) {
          if (a.kind == Atom::Const || a.kind == Atom::Stack || a.off < 0)
            continue;
          Found o = resolve(*f, {a.kind, a.id, 0});
          if (o.kind != Found::Object)
            continue;
          // Where the field is in that object.
          std::vector<int64_t> at;
          if (o.known.cls == cls)
            at.push_back(offset);
          for (const RttiInfo::Ancestor &b : rtti.ancestors[cls])
            if (b.cls == o.known.cls && b.offset && offset >= int64_t(*b.offset))
              at.push_back(offset - *b.offset);
          for (const RttiInfo::Ancestor &b : rtti.ancestors[o.known.cls])
            if (b.cls == cls && b.offset)
              at.push_back(offset + *b.offset);
          for (int64_t k : at) {
            if (a.off >= k + 8 || a.off + int64_t(st.width) <= k)
              continue;
            const bool zero = st.value == Val::of({});
            if (zero && a.off <= k && a.off + int64_t(st.width) >= k + 8)
              all.push_back({Found::Null, {}});
            else if (a.off != k || st.width != 8)
              all.push_back({});
            else
              all.push_back(resolveAll(st.value, [&](const Atom &v) { return resolve(*f, v); }));
            if (all.back().kind == Found::Unknown) {
              --depth;
              return {};
            }
          }
        }
    }
    --depth;
    Found out = merge(all);
    out.known.sure = false;
    return out;
  }

  Found result(uint64_t addr) {
    if (auto al = image.pltAliasMap().find(addr); al != image.pltAliasMap().end())
      addr = al->second;
    auto [it, isNew] = results.try_emplace(addr, Found{});
    if (!isNew)
      return it->second;
    auto proto = declaredPrototype(image, addr);
    if (proto && !proto->retUnknown && llvm::StringRef(proto->ret.spelling).trim() != "void *") {
      if (auto c = classOfType(rtti, proto->ret.spelling))
        it->second = {Found::Object, {*c, true, false}};
      return it->second;
    }
    const Function *f = function(addr);
    if (!f || !f->facts->complete || f->resultArea)
      return {};
    Found out = resolveAll(f->facts->returns, [&](const Atom &a) { return resolve(*f, a); });
    if (out.kind == Found::Pending)
      out = {};
    return it->second = out;
  }

  Found resultOf(llvm::ArrayRef<uint64_t> fns) {
    constexpr size_t kMaxTargets = 32;
    if (fns.empty() || fns.size() > kMaxTargets)
      return {};
    std::vector<Found> all;
    for (uint64_t fn : fns) {
      all.push_back(result(fn));
      if (all.back().kind == Found::Unknown)
        return {};
    }
    return merge(all);
  }
};

ObjectFlow::ObjectFlow(const BinaryImage &image) : impl(std::make_unique<Impl>(image)) {}
ObjectFlow::~ObjectFlow() = default;

std::optional<KnownClass> ObjectFlow::field(size_t cls, int64_t offset) {
  Found f = impl->field(cls, offset);
  return f.kind == Found::Object ? std::optional<KnownClass>(f.known) : std::nullopt;
}

std::optional<KnownClass> ObjectFlow::returned(uint64_t addr) {
  Found f = impl->result(addr);
  return f.kind == Found::Object ? std::optional<KnownClass>(f.known) : std::nullopt;
}

std::optional<KnownClass> ObjectFlow::returned(llvm::ArrayRef<uint64_t> fns) {
  Found f = impl->resultOf(fns);
  return f.kind == Found::Object ? std::optional<KnownClass>(f.known) : std::nullopt;
}
