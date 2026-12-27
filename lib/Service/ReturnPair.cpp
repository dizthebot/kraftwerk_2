//===- ReturnPair.cpp - Results in two registers --------------------------===//

#include "kraftwerk/Service/ReturnPair.h"

#include "kraftwerk/Service/Disassembler.h"
#include "kraftwerk/Target/AArch64/Decoder.h"
#include "kraftwerk/Target/Common/Lifter.h"

#include "llvm/MC/MCInst.h"
#include "llvm/MC/MCInstrDesc.h"

#include <Zydis/Zydis.h>

#include <algorithm>
#include <map>
#include <vector>

using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

/// What an instruction does to the two result registers and the flags.
struct Effects {
  bool readsHi = false, writesHi = false, writesLo = false;
  bool partialHi = false; // dl, dx: the rest of the register stays
  bool zeroHi = false;    // sets it to zero
  bool zeroOther = false; // sets a register that is no result to zero
  bool junkHi = false;    // the write comes with something else
  bool readsFlags = false, writesFlags = false;
};

Effects x86Effects(const ZydisDecodedInstruction &insn, const ZydisDecodedOperand *ops) {
  Effects e;
  auto full = [](ZydisRegister r) {
    return ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
  };
  auto touches = [&](ZydisRegister r, ZydisRegister what) {
    return r != ZYDIS_REGISTER_NONE && full(r) == what;
  };
  unsigned written = 0;
  bool hiddenHi = false, writesMemory = false;
  for (unsigned i = 0; i < insn.operand_count; ++i) {
    const ZydisDecodedOperand &o = ops[i];
    const bool reads = o.actions & ZYDIS_OPERAND_ACTION_MASK_READ;
    const bool writes = o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE;
    if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
      e.readsHi |= touches(o.mem.base, ZYDIS_REGISTER_RDX) ||
                   touches(o.mem.index, ZYDIS_REGISTER_RDX);
      writesMemory |= writes;
    } else if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
      const bool hi = touches(o.reg.value, ZYDIS_REGISTER_RDX);
      if (hi && reads)
        e.readsHi = true;
      if (writes && ZydisRegisterGetClass(full(o.reg.value)) == ZYDIS_REGCLASS_GPR64)
        ++written;
      if (hi && writes) {
        e.writesHi = true;
        e.partialHi = o.size < 32 || (o.actions & ZYDIS_OPERAND_ACTION_CONDWRITE);
        hiddenHi |= o.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN;
      }
      if (writes && touches(o.reg.value, ZYDIS_REGISTER_RAX))
        e.writesLo = true;
    }
  }
  // xchg rax, rdx puts both results in place.
  const bool swap = insn.mnemonic == ZYDIS_MNEMONIC_XCHG && e.writesLo;
  e.junkHi = e.writesHi && !swap &&
             (hiddenHi || written > 1 || writesMemory ||
              insn.mnemonic == ZYDIS_MNEMONIC_POP);
  if (insn.operand_count_visible >= 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
      ops[0].size >= 32) {
    const bool same = ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                      ops[0].reg.value == ops[1].reg.value;
    if ((same && (insn.mnemonic == ZYDIS_MNEMONIC_XOR || insn.mnemonic == ZYDIS_MNEMONIC_SUB)) ||
        (insn.mnemonic == ZYDIS_MNEMONIC_MOV &&
         ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ops[1].imm.value.u == 0)) {
      e.zeroHi = e.writesHi;
      e.zeroOther = !e.writesHi && !e.writesLo && written;
      if (same && e.writesHi) // reads nothing
        e.readsHi = false;
    }
  }
  // System calls take it as an argument; the operands do not say so.
  if (insn.mnemonic == ZYDIS_MNEMONIC_SYSCALL || insn.mnemonic == ZYDIS_MNEMONIC_SYSENTER ||
      insn.mnemonic == ZYDIS_MNEMONIC_INT)
    e.readsHi = true;
  if (insn.cpu_flags) {
    e.readsFlags = insn.cpu_flags->tested != 0;
    e.writesFlags = (insn.cpu_flags->modified | insn.cpu_flags->set_0 |
                     insn.cpu_flags->set_1 | insn.cpu_flags->undefined) != 0;
  }
  return e;
}

Effects a64Effects(const llvm::MCInst &inst, a64::Decoder &dec) {
  using RegRef = a64::RegRef;
  Effects e;
  const llvm::MCInstrDesc &d = dec.desc(inst.getOpcode());
  auto holds = [&](unsigned mcReg, unsigned x) {
    RegRef r = dec.reg(mcReg);
    if (r.kind == RegRef::X || r.kind == RegRef::W)
      return r.idx == x;
    if (r.kind == RegRef::XPair || r.kind == RegRef::WPair)
      return r.idx == x || (r.idx + 1 == x && !r.zrHigh);
    return false;
  };
  for (unsigned i = 0; i < inst.getNumOperands(); ++i) {
    const llvm::MCOperand &o = inst.getOperand(i);
    if (!o.isReg() || !o.getReg())
      continue;
    if (i < d.getNumDefs()) {
      e.writesHi |= holds(o.getReg(), 1);
      e.writesLo |= holds(o.getReg(), 0);
    } else {
      e.readsHi |= holds(o.getReg(), 1);
    }
  }
  auto isFlags = [&](unsigned r) { return dec.regName(r).equals_insensitive("nzcv"); };
  e.readsFlags = llvm::any_of(d.implicit_uses(), isFlags);
  e.writesFlags = llvm::any_of(d.implicit_defs(), isFlags);
  // An atomic operation's old value, a store-exclusive's status, a
  // written-back address.
  e.junkHi = e.writesHi && d.mayStore();
  llvm::StringRef name = dec.opcodeName(inst.getOpcode());
  auto zr = [&](unsigned i) {
    return i < inst.getNumOperands() && inst.getOperand(i).isReg() &&
           dec.reg(inst.getOperand(i).getReg()).kind == RegRef::ZR;
  };
  const bool zero =
      ((name == "MOVZXi" || name == "MOVZWi") && inst.getOperand(1).isImm() &&
       inst.getOperand(1).getImm() == 0) ||
      ((name == "ORRXrs" || name == "ORRWrs") && zr(1) && zr(2));
  if (name == "SVC" || name == "HVC" || name == "SMC") // its arguments
    e.readsHi = true;
  e.zeroHi = zero && e.writesHi;
  e.zeroOther = zero && !e.writesHi && !e.writesLo;
  return e;
}

struct Node {
  Insn::Kind kind = Insn::Kind::Other;
  Effects e;
  std::vector<uint64_t> next;
  std::optional<uint64_t> target;
  PairCallee callee;    // of a call or tail call
  bool tail = false;    // leaves the function by a jump
  bool liveOut = false; // the second register may be read after it
  unsigned in = 0;      // SecondReturn bits before it
};

} // namespace

unsigned service::secondReturnSources(const BinaryImage &image, uint64_t entry,
                                      llvm::ArrayRef<uint64_t> blocks,
                                      const PairLookup &callee) {
  using Kind = Insn::Kind;
  const bool a64 = image.arch() == BinaryImage::Arch::AArch64;
  if (!a64 && image.arch() != BinaryImage::Arch::X86_64)
    return 0;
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
          n.callee.readsSecond = false;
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
    return 0;

  std::map<uint64_t, std::vector<uint64_t>> preds;
  for (auto &[a, n] : nodes)
    for (uint64_t t : n.next)
      preds[t].push_back(a);

  auto isCall = [](const Node &n) {
    return n.kind == Kind::Call || n.kind == Kind::IndirectCall;
  };
  // Backward: may the second register be read, by anything but a return?
  // Calls and jumps out of the function may take it as an argument.
  auto liveIn = [&](const Node &n) {
    if (n.e.readsHi || ((isCall(n) || n.tail) && n.callee.readsSecond))
      return true;
    return n.liveOut && !isCall(n) && !(n.e.writesHi && !n.e.partialHi);
  };
  std::vector<uint64_t> work;
  for (auto &[a, n] : nodes)
    if (liveIn(n))
      work.push_back(a);
  while (!work.empty()) {
    uint64_t a = work.back();
    work.pop_back();
    for (uint64_t p : preds[a]) {
      Node &n = nodes[p];
      if (n.liveOut)
        continue;
      const bool before = liveIn(n);
      n.liveOut = true;
      if (!before && liveIn(n))
        work.push_back(p);
    }
  }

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

  // Zeroing that only scrubs the register: next to that of a register which is
  // no result (-fzero-call-used-regs), or right after its last use (GCC
  // clears the stack protector's value).
  auto scrubs = [&](uint64_t a) {
    if (!nodes[a].e.zeroHi)
      return false;
    for (uint64_t t : nodes[a].next)
      if (nodes[t].e.zeroOther)
        return true;
    return llvm::any_of(preds[a], [&](uint64_t p) {
      return nodes[p].e.zeroOther || nodes[p].e.readsHi;
    });
  };

  constexpr unsigned kOfCall = kSecondCallPair | kSecondCall;
  auto ofCallee = [&](const Node &n) -> unsigned {
    return n.callee.returnsPair ? kSecondCallPair : kSecondCall;
  };
  // Forward: where it comes from.
  std::map<uint64_t, unsigned> gen; // what a write or call leaves
  for (auto &[a, n] : nodes) {
    if (isCall(n)) {
      gen[a] = ofCallee(n);
      // Read here (stored, say): no evidence that it is returned as well.
      if (gen[a] == kSecondCallPair && n.liveOut)
        gen[a] = kSecondCall;
    }
    else if (n.e.writesHi)
      gen[a] = n.liveOut                      ? kSecondUsed
               : n.e.junkHi                   ? kSecondJunk
               : flagsRead(a)                 ? kSecondFlags
               : scrubs(a)                    ? kSecondZero
                                              : kSecondResult;
  }
  unsigned sources = 0;
  auto enter = [&](uint64_t a, unsigned bits) {
    Node &n = nodes[a];
    if ((n.in | bits) != n.in) {
      n.in |= bits;
      work.push_back(a);
    }
  };
  enter(entry, kSecondEntry);
  for (uint64_t b : unfollowed)
    enter(b, kSecondUnknown);
  while (!work.empty()) {
    uint64_t a = work.back();
    work.pop_back();
    Node &n = nodes[a];
    unsigned out = n.in;
    if (n.e.writesLo && !isCall(n) && (out & kOfCall))
      out = (out & ~kOfCall) | kSecondStale;
    if (auto g = gen.find(a); g != gen.end())
      out = g->second;
    if (n.kind == Kind::Ret)
      sources |= n.in;
    else if (n.tail && n.target)
      sources |= ofCallee(n);
    for (uint64_t t : n.next)
      enter(t, out);
  }
  return sources;
}

bool service::isPairReturn(unsigned s) {
  if (s & kSecondJunk)
    return false;
  // A result handed on is weaker evidence than one written here: any function
  // ending in such a call has it, unless the first register was set since.
  return (s & kSecondResult) || ((s & kSecondCallPair) && !(s & kSecondStale));
}
