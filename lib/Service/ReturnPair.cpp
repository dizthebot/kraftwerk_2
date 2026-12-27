//===- ReturnPair.cpp - Which registers hold a function's result ----------===//

#include "kraftwerk/Service/ReturnPair.h"

#include "kraftwerk/Service/Disassembler.h"
#include "kraftwerk/Target/AArch64/Decoder.h"
#include "kraftwerk/Target/Common/Lifter.h"
#ifdef KRAFTWERK_HAVE_RISCV
#include "kraftwerk/Target/RISCV/Decoder.h"
#endif

#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCInstrDesc.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <map>
#include <set>
#include <vector>

using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

/// What an instruction does to a result register and the flags.
struct Effects {
  bool reads = false, writes = false;
  bool partial = false; // dl, dx: the rest of the register stays
  bool zero = false;    // sets it to zero
  bool junk = false;    // the write comes with something else
};
/// And to all of them.
struct InsnEffects {
  Effects of[kResultRegs];
  bool zeroOther = false; // sets a general register that is no result to zero
  bool zeroOtherFp = false;
  bool readsFlags = false, writesFlags = false;
  unsigned fpBits = 0; // written to the first vector register
  bool single = false; // writes one register and nothing else
  // x86: the vector register it writes, the scalar's width there, and for a
  // copy of a whole register the one it is from.
  int vector = -1, copyOf = -1;
  unsigned vectorBits = 0;
};

bool isFp(unsigned r) { return r >= kFp0; }

InsnEffects x86Effects(const ZydisDecodedInstruction &insn, const ZydisDecodedOperand *ops) {
  InsnEffects e;
  auto full = [](ZydisRegister r) {
    return ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
  };
  constexpr ZydisRegister regs[kResultRegs] = {ZYDIS_REGISTER_RAX,  ZYDIS_REGISTER_RDX,
                                               ZYDIS_REGISTER_ZMM0, ZYDIS_REGISTER_ZMM1,
                                               ZYDIS_REGISTER_NONE, ZYDIS_REGISTER_NONE};
  if (insn.mnemonic == ZYDIS_MNEMONIC_VZEROUPPER)
    return e;
  const bool same = insn.operand_count_visible >= 2 &&
                    ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    ops[insn.operand_count_visible - 1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                    ops[insn.operand_count_visible - 1].reg.value == ops[1].reg.value &&
                    (insn.operand_count_visible > 2 || ops[0].reg.value == ops[1].reg.value);
  bool zero = false;
  switch (insn.mnemonic) {
  case ZYDIS_MNEMONIC_XOR:
  case ZYDIS_MNEMONIC_SUB:
    zero = same && ops[0].size >= 32;
    break;
  case ZYDIS_MNEMONIC_MOV:
    zero = ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ops[0].size >= 32 &&
           ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[1].imm.value.u == 0;
    break;
  case ZYDIS_MNEMONIC_PXOR:
  case ZYDIS_MNEMONIC_XORPS:
  case ZYDIS_MNEMONIC_XORPD:
  case ZYDIS_MNEMONIC_VPXOR:
  case ZYDIS_MNEMONIC_VXORPS:
  case ZYDIS_MNEMONIC_VXORPD:
    zero = same;
    break;
  default:
    break;
  }
  unsigned written = 0;
  bool writesMemory = false, writesResult = false, writesFpResult = false;
  for (unsigned i = 0; i < insn.operand_count; ++i) {
    const bool writes = ops[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE;
    writesMemory |= writes && ops[i].type == ZYDIS_OPERAND_TYPE_MEMORY;
    if (writes && ops[i].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        ops[i].reg.value != ZYDIS_REGISTER_RFLAGS && ops[i].reg.value != ZYDIS_REGISTER_EFLAGS &&
        ops[i].reg.value != ZYDIS_REGISTER_FLAGS && ops[i].reg.value != ZYDIS_REGISTER_RIP)
      ++written;
  }
  for (unsigned r = 0; r < kResultRegs; ++r) {
    if (regs[r] == ZYDIS_REGISTER_NONE)
      continue;
    Effects &f = e.of[r];
    bool hidden = false;
    for (unsigned i = 0; i < insn.operand_count; ++i) {
      const ZydisDecodedOperand &o = ops[i];
      if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        f.reads |= (o.mem.base != ZYDIS_REGISTER_NONE && full(o.mem.base) == regs[r]) ||
                   (o.mem.index != ZYDIS_REGISTER_NONE && full(o.mem.index) == regs[r]);
      } else if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && o.reg.value != ZYDIS_REGISTER_NONE &&
                 full(o.reg.value) == regs[r]) {
        if ((o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) && !zero)
          f.reads = true;
        if (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) {
          f.writes = true;
          f.partial = !isFp(r) && o.size < 32;
          hidden |= o.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN;
          (isFp(r) ? writesFpResult : writesResult) = true;
        }
      }
    }
    f.zero = f.writes && zero;
    f.junk = f.writes && (hidden || written > 1 || writesMemory ||
                          insn.mnemonic == ZYDIS_MNEMONIC_POP);
    // System calls take them as arguments; the operands do not say so.
    if (!isFp(r) && (insn.mnemonic == ZYDIS_MNEMONIC_SYSCALL ||
                     insn.mnemonic == ZYDIS_MNEMONIC_SYSENTER || insn.mnemonic == ZYDIS_MNEMONIC_INT))
      f.reads = true;
  }
  // xchg rax, rdx puts both results in place.
  if (insn.mnemonic == ZYDIS_MNEMONIC_XCHG && e.of[kInt0].writes && e.of[kInt1].writes)
    e.of[kInt0].junk = e.of[kInt1].junk = false;
  // The first result with the second on the side (`mul`), or left by a
  // system call, a string instruction or the like: results all the same.
  e.single = written == 1 && !writesMemory;
  e.of[kInt0].junk = e.of[kInt0].junk && insn.mnemonic == ZYDIS_MNEMONIC_POP;
  const bool gprZero = zero && ops[0].size <= 64;
  e.zeroOther = gprZero && !writesResult && written;
  e.zeroOtherFp = zero && !gprZero && !writesFpResult && written;
  auto vectorIndex = [&](const ZydisDecodedOperand &o) {
    if (o.type != ZYDIS_OPERAND_TYPE_REGISTER)
      return -1;
    ZydisRegister r = full(o.reg.value);
    return r >= ZYDIS_REGISTER_ZMM0 && r <= ZYDIS_REGISTER_ZMM31 ? int(r - ZYDIS_REGISTER_ZMM0) : -1;
  };
  if (insn.operand_count_visible && (ops[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE))
    e.vector = vectorIndex(ops[0]);
  if (e.vector >= 0) {
    // The scalar's width; none for a copy of the whole register.
    const auto &src = ops[insn.operand_count_visible - 1];
    switch (insn.mnemonic) {
    case ZYDIS_MNEMONIC_MOVUPS: case ZYDIS_MNEMONIC_VMOVUPS:
    case ZYDIS_MNEMONIC_MOVAPS: case ZYDIS_MNEMONIC_MOVAPD: case ZYDIS_MNEMONIC_MOVDQA:
    case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVAPD: case ZYDIS_MNEMONIC_VMOVDQA:
      e.vectorBits = src.type == ZYDIS_OPERAND_TYPE_MEMORY ? 128 : 0;
      e.copyOf = vectorIndex(src);
      break;
    // Of one lane they are how a scalar's sign is changed or tested.
    case ZYDIS_MNEMONIC_ANDPS: case ZYDIS_MNEMONIC_ANDPD: case ZYDIS_MNEMONIC_ANDNPS:
    case ZYDIS_MNEMONIC_ANDNPD: case ZYDIS_MNEMONIC_ORPS: case ZYDIS_MNEMONIC_ORPD:
    case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR:
    case ZYDIS_MNEMONIC_PAND: case ZYDIS_MNEMONIC_POR: case ZYDIS_MNEMONIC_PANDN:
    case ZYDIS_MNEMONIC_VANDPS: case ZYDIS_MNEMONIC_VANDPD: case ZYDIS_MNEMONIC_VANDNPS:
    case ZYDIS_MNEMONIC_VANDNPD: case ZYDIS_MNEMONIC_VORPS: case ZYDIS_MNEMONIC_VORPD:
    case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR:
      break;
    case ZYDIS_MNEMONIC_CVTSI2SD: case ZYDIS_MNEMONIC_CVTSS2SD: case ZYDIS_MNEMONIC_VCVTSI2SD:
    case ZYDIS_MNEMONIC_CVTPS2PD: case ZYDIS_MNEMONIC_CVTDQ2PD: // MSVC, for scalars
    case ZYDIS_MNEMONIC_VCVTSS2SD: case ZYDIS_MNEMONIC_MOVQ: case ZYDIS_MNEMONIC_VMOVQ:
      e.vectorBits = 64;
      break;
    case ZYDIS_MNEMONIC_CVTSI2SS: case ZYDIS_MNEMONIC_CVTSD2SS: case ZYDIS_MNEMONIC_VCVTSI2SS:
    case ZYDIS_MNEMONIC_CVTPD2PS: case ZYDIS_MNEMONIC_CVTDQ2PS:
    case ZYDIS_MNEMONIC_VCVTSD2SS: case ZYDIS_MNEMONIC_MOVD: case ZYDIS_MNEMONIC_VMOVD:
      e.vectorBits = 32;
      break;
    default: {
      llvm::StringRef name = ZydisMnemonicGetString(insn.mnemonic);
      e.vectorBits = name.ends_with("sd") ? 64 : name.ends_with("ss") ? 32
                 : name.contains("213s") || name.contains("231s") || name.contains("132s")
                     ? (name.ends_with("d") ? 64 : 32)
                     : 128;
    }
    }
    if (e.of[kFp0].writes)
      e.fpBits = e.vectorBits;
  }
  if (insn.cpu_flags) {
    e.readsFlags = insn.cpu_flags->tested != 0;
    e.writesFlags = (insn.cpu_flags->modified | insn.cpu_flags->set_0 |
                     insn.cpu_flags->set_1 | insn.cpu_flags->undefined) != 0;
  }
  return e;
}

InsnEffects a64Effects(const llvm::MCInst &inst, a64::Decoder &dec) {
  using RegRef = a64::RegRef;
  InsnEffects e;
  const llvm::MCInstrDesc &d = dec.desc(inst.getOpcode());
  auto holds = [&](RegRef r, unsigned reg) {
    const unsigned x = isFp(reg) ? reg - kFp0 : reg;
    switch (r.kind) {
    case RegRef::X:
    case RegRef::W: return !isFp(reg) && r.idx == x;
    case RegRef::XPair:
    case RegRef::WPair: return !isFp(reg) && (r.idx == x || (r.idx + 1 == x && !r.zrHigh));
    case RegRef::V: return isFp(reg) && r.idx == x;
    case RegRef::VTuple: return isFp(reg) && (x + 32 - r.idx) % 32 < r.count;
    default: return false;
    }
  };
  bool any = false, anyFp = false;
  for (unsigned i = 0; i < inst.getNumOperands(); ++i) {
    const llvm::MCOperand &o = inst.getOperand(i);
    if (!o.isReg() || !o.getReg())
      continue;
    RegRef r = dec.reg(o.getReg());
    for (unsigned k = 0; k < kResultRegs; ++k) {
      if (!holds(r, k))
        continue;
      if (i >= d.getNumDefs()) {
        e.of[k].reads = true;
        continue;
      }
      e.of[k].writes = true;
      (isFp(k) ? anyFp : any) = true;
      if (k == kFp0 && r.kind == RegRef::V)
        e.fpBits = r.width >= 32 ? r.width : 0;
    }
  }
  e.single = d.getNumDefs() == 1 && !d.mayStore();
  auto isFlags = [&](unsigned r) { return dec.regName(r).equals_insensitive("nzcv"); };
  e.readsFlags = llvm::any_of(d.implicit_uses(), isFlags);
  e.writesFlags = llvm::any_of(d.implicit_defs(), isFlags);
  llvm::StringRef name = dec.opcodeName(inst.getOpcode());
  auto zr = [&](unsigned i) {
    return i < inst.getNumOperands() && inst.getOperand(i).isReg() &&
           dec.reg(inst.getOperand(i).getReg()).kind == RegRef::ZR;
  };
  const bool zero =
      ((name == "MOVZXi" || name == "MOVZWi") && inst.getOperand(1).isImm() &&
       inst.getOperand(1).getImm() == 0) ||
      ((name == "ORRXrs" || name == "ORRWrs") && zr(1) && zr(2));
  const bool zeroFp = name.starts_with("MOVID") || name.starts_with("MOVIv")
                          ? inst.getOperand(1).isImm() && inst.getOperand(1).getImm() == 0
                          : false;
  if (zeroFp)
    e.fpBits = 0;
  for (unsigned k = 0; k < kResultRegs; ++k) {
    Effects &f = e.of[k];
    // An atomic operation's old value, a store-exclusive's status, a
    // written-back address.
    f.junk = f.writes && d.mayStore();
    f.zero = f.writes && (isFp(k) ? zeroFp : zero);
    if (!isFp(k) && (name == "SVC" || name == "HVC" || name == "SMC")) // its arguments
      f.reads = true;
  }
  e.of[kInt0].junk = false;
  e.zeroOther = zero && !any;
  e.zeroOtherFp = zeroFp && !anyFp;
  return e;
}

#ifdef KRAFTWERK_HAVE_RISCV
InsnEffects rvEffects(const llvm::MCInst &inst, rv::Decoder &dec) {
  using RegRef = rv::RegRef;
  InsnEffects e;
  const llvm::MCInstrDesc &d = dec.desc(inst.getOpcode());
  e.single = d.getNumDefs() == 1 && !d.mayStore();
  bool any = false, anyFp = false;
  for (unsigned i = 0; i < inst.getNumOperands(); ++i) {
    const llvm::MCOperand &o = inst.getOperand(i);
    if (!o.isReg() || !o.getReg())
      continue;
    RegRef r = dec.reg(o.getReg());
    unsigned k = kResultRegs; // a0, a1, fa0, fa1
    if (r.kind == RegRef::X && (r.idx == 10 || r.idx == 11))
      k = kInt0 + r.idx - 10;
    else if (r.kind == RegRef::F && (r.idx == 10 || r.idx == 11))
      k = kFp0 + r.idx - 10;
    if (k == kResultRegs)
      continue;
    if (i >= d.getNumDefs()) {
      e.of[k].reads = true;
      continue;
    }
    e.of[k].writes = true;
    (isFp(k) ? anyFp : any) = true;
    if (k == kFp0)
      e.fpBits = r.width;
  }
  llvm::StringRef name = dec.opcodeName(inst.getOpcode());
  const bool zero =
      (name == "C_LI" && inst.getOperand(1).isImm() && inst.getOperand(1).getImm() == 0) ||
      (name == "ADDI" && inst.getOperand(1).isReg() && inst.getOperand(2).isImm() &&
       inst.getOperand(2).getImm() == 0 &&
       dec.reg(inst.getOperand(1).getReg()).kind == RegRef::ZR);
  for (unsigned k = 0; k < kResultRegs; ++k) {
    Effects &f = e.of[k];
    f.junk = f.writes && d.mayStore();
    f.zero = f.writes && zero;
    if (!isFp(k) && (name == "ECALL" || name == "EBREAK"))
      f.reads = true;
  }
  e.of[kInt0].junk = false;
  e.zeroOther = zero && !any;
  return e;
}
#endif

struct Node {
  Insn::Kind kind = Insn::Kind::Other;
  InsnEffects e;
  std::vector<uint64_t> next;
  std::optional<uint64_t> target;
  CalleeResults callee; // of a call or tail call
  bool tail = false;    // leaves the function by a jump
  // For the register looked at:
  bool liveOut = false; // it may be read after it
  unsigned in = 0;      // ResultFrom bits before it
};

} // namespace

ResultSources service::resultSources(const BinaryImage &image, uint64_t entry,
                                     llvm::ArrayRef<uint64_t> blocks,
                                     const CalleeLookup &callee) {
  using Kind = Insn::Kind;
  const bool a64 = image.arch() == BinaryImage::Arch::AArch64;
  const bool riscv = image.arch() == BinaryImage::Arch::RISCV64;
  ResultSources out;
#ifndef KRAFTWERK_HAVE_RISCV
  if (riscv)
    return out;
#endif
  if (!a64 && !riscv && image.arch() != BinaryImage::Arch::X86_64)
    return out;
  constexpr size_t kMaxInsns = 20000;
  const auto &starts = image.functions();
  auto otherFunction = [&](uint64_t a) {
    return a != entry && std::binary_search(starts.begin(), starts.end(), a);
  };

  static thread_local Disassembler dis;
  ZydisDecoder zdec;
  ZydisDecoderInit(&zdec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

  // The callee's name: an import's, or a function's of the image (its own
  // copy of std::__throw_length_error).
  auto calleeName = [&](const Insn &in) -> std::string {
    if (in.kind == Kind::IndirectCall && in.memRef)
      return image.importAt(*in.memRef).value_or("");
    if (in.kind != Kind::Call || !in.target)
      return "";
    if (auto t = image.importThunks().find(*in.target); t != image.importThunks().end())
      return t->second;
    auto al = image.pltAliasMap().find(*in.target);
    return image.symbolAt(al != image.pltAliasMap().end() ? al->second : *in.target).value_or("");
  };

  // The instructions, from the entry and then from code not reached that way.
  std::map<uint64_t, Node> nodes;
  std::vector<uint64_t> unfollowed;
  auto explore = [&](uint64_t from) {
    std::vector<uint64_t> work{from};
    while (!work.empty()) {
      uint64_t a = work.back();
      work.pop_back();
      if (nodes.count(a) || nodes.size() >= kMaxInsns)
        continue;
      Insn in = dis.decode(image, a);
      Node &n = nodes[a];
      n.kind = in.kind;
      n.target = in.target;
      if (in.kind == Kind::Invalid)
        continue;
      llvm::ArrayRef<uint8_t> bytes = image.bytesAt(a);
      if (a64) {
        llvm::MCInst mi;
        a64::Decoder &dec = a64::Decoder::get();
        if (dec.decode(bytes, a, mi))
          n.e = a64Effects(mi, dec);
      } else if (riscv) {
#ifdef KRAFTWERK_HAVE_RISCV
        llvm::MCInst mi;
        rv::Decoder &dec = rv::Decoder::get();
        unsigned size = 0;
        if (dec.decode(bytes, a, mi, size))
          n.e = rvEffects(mi, dec);
#endif
      } else {
        ZydisDecodedInstruction zi;
        ZydisDecodedOperand zo[ZYDIS_MAX_OPERAND_COUNT];
        if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&zdec, bytes.data(), bytes.size(), &zi, zo)))
          n.e = x86Effects(zi, zo);
      }
      auto go = [&](uint64_t t) {
        if (otherFunction(t))
          return false;
        n.next.push_back(t);
        work.push_back(t);
        return true;
      };
      if (in.kind == Kind::Jump || in.kind == Kind::CondJump)
        n.tail = in.target && !go(*in.target);
      else if (in.kind == Kind::IndirectJump)
        n.tail = true;
      if (in.target && callee &&
          (n.tail || in.kind == Kind::Call))
        n.callee = callee(*in.target);
      if (std::string name = calleeName(in); common::isNoReturnImport(name)) {
        if (llvm::StringRef(name).contains("__stack_chk_fail"))
          std::fill(std::begin(n.callee.reads), std::end(n.callee.reads), false);
        continue;
      }
      if (!in.endsFlow())
        go(a + in.length); // the next function: after a call that never returns
    }
  };
  explore(entry);
  std::vector<uint64_t> roots(blocks.begin(), blocks.end());
  llvm::sort(roots);
  for (uint64_t b : roots)
    if (!nodes.count(b) && !otherFunction(b)) {
      unfollowed.push_back(b);
      explore(b);
    }
  if (nodes.size() >= kMaxInsns)
    return out;

  std::map<uint64_t, std::vector<uint64_t>> preds;
  for (auto &[a, n] : nodes)
    for (uint64_t t : n.next)
      preds[t].push_back(a);

  auto isCall = [](const Node &n) {
    return n.kind == Kind::Call || n.kind == Kind::IndirectCall;
  };
  // Only the flags of an arithmetic instruction are used (`dec edx; je`).
  auto flagsRead = [&](uint64_t a) {
    const Node *n = &nodes[a];
    if (!n->e.writesFlags)
      return false;
    for (unsigned steps = 0; steps < 32 && !n->next.empty(); ++steps) {
      n = &nodes[n->next.back()]; // the fall-through
      if (n->e.readsFlags)
        return true;
      if (n->e.writesFlags || isCall(*n))
        return false;
    }
    return false;
  };

  // An instruction that only computes the next value of the register it reads
  // (`addsd xmm0, xmm1` in a loop) needs it no more than that value is needed.
  std::set<uint64_t> flagsUsed;
  for (auto &[a, n] : nodes)
    if (n.e.single && flagsRead(a))
      flagsUsed.insert(a);
  auto updates = [&](uint64_t a, const Node &n, unsigned reg) {
    const Effects &e = n.e.of[reg];
    return n.e.single && e.reads && e.writes && !isCall(n) && !n.tail && !flagsUsed.count(a);
  };

  // The width of what a copy into the first vector register copies.
  auto copiedBits = [&](uint64_t a) -> unsigned {
    int from = nodes[a].e.copyOf;
    unsigned bits = 0;
    std::vector<uint64_t> back(preds[a].begin(), preds[a].end());
    std::set<uint64_t> seen;
    while (!back.empty() && seen.size() < 64) {
      uint64_t p = back.back();
      back.pop_back();
      if (!seen.insert(p).second || isCall(nodes[p]))
        continue;
      const InsnEffects &e = nodes[p].e;
      if (e.vector == from && (e.vectorBits || e.copyOf >= 0)) {
        if (e.vectorBits <= 64)
          bits = std::max(bits, e.vectorBits);
        continue;
      }
      back.insert(back.end(), preds[p].begin(), preds[p].end());
    }
    return bits;
  };
  for (unsigned reg = 0; reg < kResultRegs; ++reg) {
    if (reg >= kFp2 && !a64)
      continue;
    const bool fp = isFp(reg);
    const bool second = reg != kInt0 && reg != kFp0;
    const unsigned first = fp ? kFp0 : kInt0;
    for (auto &[a, n] : nodes) {
      n.liveOut = false;
      n.in = 0;
    }
    // Backward: may the register be read, by anything but a return? Calls and
    // jumps out of the function may take it as an argument.
    auto liveIn = [&](uint64_t a, const Node &n) {
      const Effects &e = n.e.of[reg];
      if (updates(a, n, reg))
        return n.liveOut;
      if (e.reads || ((isCall(n) || n.tail) && n.callee.reads[reg]))
        return true;
      return n.liveOut && !isCall(n) && !(e.writes && !e.partial);
    };
    std::vector<uint64_t> work;
    for (auto &[a, n] : nodes)
      if (liveIn(a, n))
        work.push_back(a);
    while (!work.empty()) {
      uint64_t a = work.back();
      work.pop_back();
      for (uint64_t p : preds[a]) {
        Node &n = nodes[p];
        if (n.liveOut)
          continue;
        const bool before = liveIn(p, n);
        n.liveOut = true;
        if (!before && liveIn(p, n))
          work.push_back(p);
      }
    }

    // Zeroing that only scrubs the register: next to that of a register which
    // is no result (-fzero-call-used-regs), or right after its last use (GCC
    // clears the stack protector's value). The first register is zeroed to
    // return 0.
    auto scrubs = [&](uint64_t a) {
      if (!nodes[a].e.of[reg].zero || reg == kInt0)
        return false;
      auto other = [&](uint64_t t) { return fp ? nodes[t].e.zeroOtherFp : nodes[t].e.zeroOther; };
      return llvm::any_of(nodes[a].next, other) || llvm::any_of(preds[a], [&](uint64_t p) {
               return other(p) || (second && nodes[p].e.of[reg].reads);
             });
    };

    constexpr unsigned kOfCall = kFromCallee | kFromCall;
    auto ofCallee = [&](const Node &n) -> unsigned {
      return n.callee.returns[reg] ? kFromCallee : kFromCall;
    };
    // Forward: where it comes from.
    std::map<uint64_t, unsigned> gen; // what a write or call leaves
    for (auto &[a, n] : nodes) {
      const Effects &e = n.e.of[reg];
      if (isCall(n)) {
        gen[a] = ofCallee(n);
        // Read here (stored, say): no evidence that it is returned as well.
        if (second && gen[a] == kFromCallee && n.liveOut)
          gen[a] = kFromCall;
      } else if (e.writes) {
        gen[a] = n.liveOut               ? kFromUsed
                 : e.junk                ? kFromJunk
                 : !fp && flagsRead(a)   ? kFromFlags
                 : scrubs(a)             ? kFromZero
                                         : kFromResult;
      }
    }
    unsigned sources = 0;
    auto enter = [&](uint64_t a, unsigned bits) {
      Node &n = nodes[a];
      if ((n.in | bits) != n.in) {
        n.in |= bits;
        work.push_back(a);
      }
    };
    enter(entry, kFromEntry);
    for (uint64_t b : unfollowed)
      enter(b, kFromUnknown);
    while (!work.empty()) {
      uint64_t a = work.back();
      work.pop_back();
      Node &n = nodes[a];
      unsigned leaves = n.in;
      if (second && n.e.of[first].writes && !isCall(n) && (leaves & kOfCall))
        leaves = (leaves & ~kOfCall) | kFromStale;
      if (auto g = gen.find(a); g != gen.end())
        leaves = g->second;
      if (n.kind == Kind::Ret)
        sources |= n.in;
      else if (n.tail && n.target)
        sources |= ofCallee(n);
      for (uint64_t t : n.next)
        enter(t, leaves);
    }
    out.from[reg] = sources;
    if (reg == kFp0)
      for (auto &[a, n] : nodes)
        if (auto g = gen.find(a); g != gen.end() || (n.tail && n.target)) {
          const bool call = isCall(n) || n.tail;
          if (g != gen.end() && g->second != kFromResult && g->second != kFromCallee)
            continue;
          if (isCall(n) && n.liveOut)
            continue; // converted, say, before it is returned
          // Where one return gives a scalar, all of them do: packed
          // instructions work on scalars as well.
          const unsigned bits = call                 ? n.callee.fpBits
                                : n.e.copyOf >= 0 ? copiedBits(a)
                                                  : n.e.fpBits;
          if (bits && (!out.fpBits || (out.fpBits > 64) != (bits > 64)))
            out.fpBits = out.fpBits ? std::min(out.fpBits, bits) : bits;
          else
            out.fpBits = std::max(out.fpBits, bits);
        }
  }
  return out;
}
