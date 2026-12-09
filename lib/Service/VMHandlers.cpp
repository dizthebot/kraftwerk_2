//===- VMHandlers.cpp - Summaries of a VM's handlers ----------------------===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// Each handler is lifted like a function (resolution on, the whole machine
// state in and out) and read back from its optimized LLVM IR: an exit is a
// call of __kraftwerk_jump_indirect(target, state...) or a return of the
// state struct, so every register at the exit is an expression over the
// entry state (the function's arguments, in architecture order).
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/VMHandlers.h"

#include "IREvaluator.h"

#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Target/Common/ArchState.h"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/AsmParser/Parser.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/LLVMContext.h"
#include "llvm/IR/Module.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/xxhash.h"

#include <optional>
#include <regex>
#include <thread>

using namespace kraftwerk;
using namespace kraftwerk::service;

std::vector<uint64_t> service::readHandlerTable(const BinaryImage &image,
                                                uint64_t table,
                                                HandlerTableKind kind,
                                                size_t maxEntries) {
  std::vector<uint64_t> out;
  unsigned size = kind == HandlerTableKind::Rel32 ? 4 : 8;
  for (size_t i = 0; i < maxEntries; ++i) {
    llvm::ArrayRef<uint8_t> b = image.bytesAt(table + i * size);
    if (b.size() < size)
      break;
    uint64_t v = 0;
    for (unsigned k = 0; k < size; ++k)
      v |= uint64_t(b[k]) << (8 * k);
    uint64_t t = kind == HandlerTableKind::Rel32
                     ? table + uint64_t(int64_t(int32_t(uint32_t(v))))
                     : v;
    if (!image.isExecutable(t))
      break;
    out.push_back(t);
  }
  return out;
}

namespace {

/// Prints IR values as expressions over the entry registers.
class Printer {
public:
  Printer(const common::ArchInfo &arch, llvm::Function &f,
          const HandlerSummaryOptions *naming = nullptr)
      : arch(arch) {
    unsigned i = 0;
    for (llvm::Argument &a : f.args()) {
      names[&a] = i < arch.numValues ? arch.valueName(i) : a.getName().str();
      if (naming && int(i) == naming->vipIdx)
        names[&a] = "vip";
      if (naming && int(i) == naming->ctxIdx)
        names[&a] = "ctx";
      ++i;
    }
    if (naming && (naming->vipIdx >= 0 || naming->ctxIdx >= 0)) {
      vip = naming->vipIdx;
      ctxReg = naming->ctxIdx;
      hasKey = naming->namingKey;
      keyOff = naming->namingKeyOffset;
    }
  }

  /// ptr = argument + constant.
  static std::optional<std::pair<unsigned, int64_t>> argPlus(llvm::Value *v, unsigned depth = 0) {
    if (depth > 6)
      return std::nullopt;
    if (auto *a = llvm::dyn_cast<llvm::Argument>(v))
      return std::make_pair(a->getArgNo(), int64_t(0));
    if (auto *c = llvm::dyn_cast<llvm::CastInst>(v))
      return argPlus(c->getOperand(0), depth + 1);
    if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(v))
      if (g->getNumIndices() == 1 && g->getSourceElementType()->isIntegerTy(8))
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(g->getOperand(1)))
          if (auto b = argPlus(g->getPointerOperand(), depth + 1))
            return std::make_pair(b->first, b->second + k->getSExtValue());
    if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(v))
      if (b->getOpcode() == llvm::Instruction::Add || b->getOpcode() == llvm::Instruction::Sub)
        if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(b->getOperand(1)))
          if (auto x = argPlus(b->getOperand(0), depth + 1))
            return std::make_pair(x->first, b->getOpcode() == llvm::Instruction::Add
                                                ? x->second + k->getSExtValue()
                                                : x->second - k->getSExtValue());
    return std::nullopt;
  }

  /// A memory place in the VM's names, or empty.
  std::string place(llvm::Value *ptr, unsigned bits) {
    auto ap = argPlus(ptr);
    if (!ap)
      return "";
    std::string w = bits == 64 ? "" : ":" + std::to_string(bits);
    auto hex = [](int64_t o) {
      return o < 0 ? "-0x" + llvm::utohexstr(uint64_t(-o), true) : "0x" + llvm::utohexstr(uint64_t(o), true);
    };
    if (int(ap->first) == ctxReg) {
      if (hasKey && ap->second == keyOff)
        return "key" + w;
      return "ctx[" + hex(ap->second) + "]" + w;
    }
    if (int(ap->first) == vip)
      return "ins[" + hex(ap->second) + "]" + w;
    return "";
  }

  /// The memory place a store writes, printed.
  std::string storePlace(llvm::Value *ptr, unsigned bits) {
    std::string n = place(ptr, bits);
    if (!n.empty())
      return n;
    budget = 600;
    return "[" + print(ptr, 0) + "]:" + std::to_string(bits);
  }

  std::string expr(llvm::Value *v) {
    budget = 600;
    return print(v, 0);
  }

  /// The value is an address on the machine stack (entry sp + offset).
  bool onStack(llvm::Value *v, unsigned depth = 0) {
    if (depth > 8)
      return false;
    if (auto *a = llvm::dyn_cast<llvm::Argument>(v))
      return a->getArgNo() == arch.spIdx;
    if (auto *c = llvm::dyn_cast<llvm::CastInst>(v))
      return onStack(c->getOperand(0), depth + 1);
    if (auto *g = llvm::dyn_cast<llvm::GetElementPtrInst>(v))
      return onStack(g->getPointerOperand(), depth + 1);
    if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(v))
      if (b->getOpcode() == llvm::Instruction::Add ||
          b->getOpcode() == llvm::Instruction::Sub ||
          b->getOpcode() == llvm::Instruction::Or ||
          b->getOpcode() == llvm::Instruction::And)
        return onStack(b->getOperand(0), depth + 1) ||
               (b->getOpcode() == llvm::Instruction::Add &&
                onStack(b->getOperand(1), depth + 1));
    return false;
  }

  /// The entry registers (argument numbers) `v` reads.
  void inputs(llvm::Value *v, std::set<unsigned> &out) {
    llvm::SmallPtrSet<llvm::Value *, 32> seen;
    std::vector<llvm::Value *> work{v};
    while (!work.empty()) {
      llvm::Value *x = work.back();
      work.pop_back();
      if (!seen.insert(x).second)
        continue;
      if (auto *a = llvm::dyn_cast<llvm::Argument>(x))
        out.insert(a->getArgNo());
      else if (auto *u = llvm::dyn_cast<llvm::Instruction>(x))
        for (llvm::Value *o : u->operands())
          work.push_back(o);
    }
  }

  bool isEntryValue(llvm::Value *v, unsigned idx) {
    auto *a = llvm::dyn_cast<llvm::Argument>(v);
    return a && a->getArgNo() == idx;
  }

private:
  static std::string hexOf(const llvm::APInt &k) {
    if (k.getBitWidth() == 1)
      return k.isZero() ? "false" : "true";
    std::string h = k.isNegative() && k.getBitWidth() > 8 && (-k).ult(0x10000)
                        ? "-0x" + llvm::toString(-k, 16, false)
                        : "0x" + llvm::toString(k, 16, false);
    return llvm::StringRef(h).lower();
  }

  std::string print(llvm::Value *v, unsigned depth) {
    if (budget <= 0 || depth > 24)
      return "...";
    --budget;
    if (auto it = names.find(v); it != names.end())
      return it->second;
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(v))
      return hexOf(k->getValue());
    if (llvm::isa<llvm::PoisonValue>(v) || llvm::isa<llvm::UndefValue>(v))
      return "undef";
    if (llvm::isa<llvm::ConstantPointerNull>(v))
      return "0x0";
    if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v)) {
      if (ce->isCast())
        return print(ce->getOperand(0), depth + 1);
      return "<const>";
    }
    if (auto *g = llvm::dyn_cast<llvm::GlobalValue>(v))
      return "@" + g->getName().str();
    auto *inst = llvm::dyn_cast<llvm::Instruction>(v);
    if (!inst)
      return "?";
    auto op = [&](unsigned i) { return print(inst->getOperand(i), depth + 1); };
    unsigned bits = v->getType()->isIntegerTy() ? v->getType()->getIntegerBitWidth() : 64;
    switch (inst->getOpcode()) {
    case llvm::Instruction::IntToPtr:
    case llvm::Instruction::PtrToInt:
    case llvm::Instruction::BitCast:
    case llvm::Instruction::Freeze:
      return op(0);
    case llvm::Instruction::ZExt:
      return "zx" + std::to_string(bits) + "(" + op(0) + ")";
    case llvm::Instruction::SExt:
      return "sx" + std::to_string(bits) + "(" + op(0) + ")";
    case llvm::Instruction::Trunc:
      return "(u" + std::to_string(bits) + ")" + op(0);
    case llvm::Instruction::Load: {
      std::string n = place(inst->getOperand(0), bits);
      if (!n.empty())
        return n;
      return "[" + op(0) + "]:" + std::to_string(bits);
    }
    case llvm::Instruction::GetElementPtr: {
      auto *g = llvm::cast<llvm::GetElementPtrInst>(inst);
      if (g->getNumIndices() == 1 && g->getSourceElementType()->isIntegerTy(8))
        return "(" + op(0) + " + " + op(1) + ")";
      return "gep(" + op(0) + ")";
    }
    case llvm::Instruction::Select:
      return "(" + op(0) + " ? " + op(1) + " : " + op(2) + ")";
    case llvm::Instruction::ICmp: {
      auto *c = llvm::cast<llvm::ICmpInst>(inst);
      return "(" + op(0) + " " + predName(c->getPredicate()) + " " + op(1) + ")";
    }
    case llvm::Instruction::PHI:
      return "phi" + std::to_string(phiId(inst));
    case llvm::Instruction::Call: {
      auto *c = llvm::cast<llvm::CallInst>(inst);
      std::string fn = "call";
      if (llvm::Function *callee = c->getCalledFunction()) {
        fn = callee->getName().str();
        if (auto id = callee->getIntrinsicID()) {
          if ((id == llvm::Intrinsic::fshl || id == llvm::Intrinsic::fshr) &&
              c->getArgOperand(0) == c->getArgOperand(1))
            return std::string(id == llvm::Intrinsic::fshl ? "rotl" : "rotr") +
                   "(" + op(0) + ", " + op(2) + ")";
          fn = llvm::Intrinsic::getBaseName(id).str();
          if (llvm::StringRef(fn).starts_with("llvm."))
            fn = fn.substr(5);
        }
      }
      std::string s = fn + "(";
      for (unsigned i = 0; i < c->arg_size(); ++i)
        s += (i ? ", " : "") + print(c->getArgOperand(i), depth + 1);
      return s + ")";
    }
    default:
      break;
    }
    // A decoded operand: an instruction field minus the key.
    if (hasKey && inst->getOpcode() == llvm::Instruction::Sub)
      if (auto *l = llvm::dyn_cast<llvm::LoadInst>(inst->getOperand(0)))
        if (auto *r = llvm::dyn_cast<llvm::LoadInst>(inst->getOperand(1))) {
          auto a = argPlus(l->getPointerOperand()), k = argPlus(r->getPointerOperand());
          if (a && k && int(a->first) == vip && int(k->first) == ctxReg && k->second == keyOff)
            return "op(0x" + llvm::utohexstr(uint64_t(a->second), true) + ")";
        }
    if (auto *b = llvm::dyn_cast<llvm::BinaryOperator>(inst)) {
      static const std::map<unsigned, const char *> ops = {
          {llvm::Instruction::Add, "+"},   {llvm::Instruction::Sub, "-"},
          {llvm::Instruction::Mul, "*"},   {llvm::Instruction::And, "&"},
          {llvm::Instruction::Or, "|"},    {llvm::Instruction::Xor, "^"},
          {llvm::Instruction::Shl, "<<"},  {llvm::Instruction::LShr, ">>"},
          {llvm::Instruction::AShr, ">>s"}, {llvm::Instruction::UDiv, "/"},
          {llvm::Instruction::SDiv, "/s"}, {llvm::Instruction::URem, "%"},
          {llvm::Instruction::SRem, "%s"}};
      auto it = ops.find(b->getOpcode());
      if (it != ops.end()) {
        // x ^ -1 reads better as ~x.
        if (b->getOpcode() == llvm::Instruction::Xor)
          if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(b->getOperand(1));
              k && k->isMinusOne())
            return "~" + op(0);
        return "(" + op(0) + " " + it->second + " " + op(1) + ")";
      }
    }
    return std::string(inst->getOpcodeName()) + "(...)";
  }

  static const char *predName(llvm::CmpInst::Predicate p) {
    switch (p) {
    case llvm::CmpInst::ICMP_EQ: return "==";
    case llvm::CmpInst::ICMP_NE: return "!=";
    case llvm::CmpInst::ICMP_ULT: return "<u";
    case llvm::CmpInst::ICMP_ULE: return "<=u";
    case llvm::CmpInst::ICMP_UGT: return ">u";
    case llvm::CmpInst::ICMP_UGE: return ">=u";
    case llvm::CmpInst::ICMP_SLT: return "<s";
    case llvm::CmpInst::ICMP_SLE: return "<=s";
    case llvm::CmpInst::ICMP_SGT: return ">s";
    case llvm::CmpInst::ICMP_SGE: return ">=s";
    default: return "?";
    }
  }

  unsigned phiId(llvm::Instruction *phi) {
    auto [it, fresh] = phis.try_emplace(phi, unsigned(phis.size()) + 1);
    return it->second;
  }

  const common::ArchInfo &arch;
  int vip = -1, ctxReg = -1;
  bool hasKey = false;
  int64_t keyOff = 0;
  std::map<llvm::Value *, std::string> names;
  std::map<llvm::Instruction *, unsigned> phis;
  int budget = 0;
};

/// The condition under which `bb` runs, from the chain of single
/// predecessors ending in conditional branches; empty for the entry.
std::string pathCondition(llvm::BasicBlock *bb, Printer &p) {
  std::vector<std::string> parts;
  for (unsigned n = 0; n < 16; ++n) {
    llvm::BasicBlock *pred = bb->getSinglePredecessor();
    if (!pred) {
      if (!bb->isEntryBlock())
        parts.push_back("...");
      break;
    }
    if (auto *br = llvm::dyn_cast<llvm::BranchInst>(pred->getTerminator());
        br && br->isConditional() && br->getSuccessor(0) != br->getSuccessor(1)) {
      std::string c = p.expr(br->getCondition());
      parts.push_back(br->getSuccessor(0) == bb ? c : "!" + c);
    } else if (auto *sw = llvm::dyn_cast<llvm::SwitchInst>(pred->getTerminator())) {
      std::string c = p.expr(sw->getCondition());
      bool found = false;
      for (auto &cs : sw->cases())
        if (cs.getCaseSuccessor() == bb) {
          parts.push_back(c + " == 0x" + llvm::toString(cs.getCaseValue()->getValue(), 16, false));
          found = true;
          break;
        }
      if (!found)
        parts.push_back(c + " is another value");
    }
    bb = pred;
  }
  std::string s;
  for (auto it = parts.rbegin(); it != parts.rend(); ++it)
    s += (s.empty() ? "" : " && ") + *it;
  return s;
}

/// The value of argument (state value) k in run t: the same for every
/// handler.
llvm::APInt entryValue(unsigned t, unsigned k, unsigned w) {
  llvm::APInt v(w, 0);
  for (unsigned b = 0; b < w; b += 64) {
    uint64_t r = mix64(mix64(t + 1) ^ (uint64_t(k) << 8 | b));
    v.insertBits(llvm::APInt(64, r).trunc(std::min(64u, w - b)), b);
  }
  return v;
}

void rehash(HandlerSummary &s) {
  std::string body;
  for (const HandlerExit &e : s.exits) {
    body += e.kind + "|" + e.cond + "|" + e.next + "\n";
    for (auto &x : e.regs)
      body += x + "\n";
    for (auto &x : e.stores)
      body += x + "\n";
  }
  s.hash = llvm::xxh3_64bits(body);
  static const std::regex constant("-?0x[0-9a-f]+");
  s.shapeHash = llvm::xxh3_64bits(std::regex_replace(body, constant, "K"));
}

HandlerSummary summarizeOne(const BinaryImage &image, uint64_t addr,
                            const common::ArchInfo &arch,
                            const HandlerSummaryOptions &opts,
                            const std::string &abi,
                            std::shared_ptr<const std::set<uint64_t>> stops) {
  HandlerSummary s;
  s.addr = addr;
  LiftRequest req;
  req.addr = addr;
  req.name = "handler_" + llvm::utohexstr(addr, true);
  req.abi = abi;
  req.resolve = true;
  req.snapshot = opts.snapshot;
  req.mba = opts.mba;
  req.returnRax = false; // the whole state in and out
  req.wantLLVM = false;
  req.wantLLVMOpt = true;
  req.wantAsm = false;
  req.cancel = opts.cancel;
  req.stopTargets = std::move(stops);
  LiftResult r = runLift(image, req);
  s.instructions = r.instructions;
  if (!r.ok) {
    s.error = r.error.empty() ? "lift failed" : r.error;
    return s;
  }
  llvm::LLVMContext ctx;
  llvm::SMDiagnostic diag;
  std::unique_ptr<llvm::Module> m = llvm::parseAssemblyString(r.llvmOpt.text, diag, ctx);
  if (!m) {
    s.error = "cannot read the optimized IR: " + diag.getMessage().str();
    return s;
  }
  llvm::Function *f = nullptr;
  for (llvm::Function &fn : *m)
    if (!fn.isDeclaration() && (!f || fn.arg_size() > f->arg_size()))
      f = &fn;
  if (!f) {
    s.error = "no function in the optimized IR";
    return s;
  }
  Printer p(arch, *f, &opts);
  // Blocks that can reach each exit, for its stores.
  auto ancestors = [&](llvm::BasicBlock *exit) {
    llvm::SmallPtrSet<llvm::BasicBlock *, 32> seen{exit};
    std::vector<llvm::BasicBlock *> work{exit};
    while (!work.empty()) {
      llvm::BasicBlock *b = work.back();
      work.pop_back();
      for (llvm::BasicBlock *pr : llvm::predecessors(b))
        if (seen.insert(pr).second)
          work.push_back(pr);
    }
    return seen;
  };
  auto addRegs = [&](HandlerExit &e, unsigned idx, llvm::Value *v) {
    if (idx >= arch.memIdx || p.isEntryValue(v, idx))
      return;
    common::StateRole role = arch.role(idx);
    if (role == common::StateRole::Flag || role == common::StateRole::Vector)
      return;
    std::string lhs = int(idx) == opts.vipIdx   ? "vip"
                      : int(idx) == opts.ctxIdx ? "ctx"
                                                : arch.valueName(idx);
    e.regs.push_back(lhs + " = " + p.expr(v));
    e.regIndex.push_back(idx);
    p.inputs(v, e.regInputs.emplace_back());
  };
  for (llvm::BasicBlock &bb : *f) {
    llvm::Instruction *term = bb.getTerminator();
    HandlerExit e;
    llvm::CallInst *jump = nullptr;
    for (llvm::Instruction &inst : bb)
      if (auto *c = llvm::dyn_cast<llvm::CallInst>(&inst))
        if (llvm::Function *callee = c->getCalledFunction();
            callee && callee->getName() == "__kraftwerk_jump_indirect")
          jump = c;
    if (jump) {
      e.kind = "dispatch";
      e.next = p.expr(jump->getArgOperand(0));
      p.inputs(jump->getArgOperand(0), e.baseInputs);
      p.inputs(jump->getArgOperand(0), e.targetInputs);
      for (unsigned i = 1; i < jump->arg_size(); ++i)
        addRegs(e, i - 1, jump->getArgOperand(i));
    } else if (auto *ret = llvm::dyn_cast<llvm::ReturnInst>(term)) {
      e.kind = "return";
      // The state struct, built by insertvalue.
      llvm::Value *agg = ret->getReturnValue();
      std::map<unsigned, llvm::Value *> fields;
      while (auto *iv = llvm::dyn_cast_or_null<llvm::InsertValueInst>(agg)) {
        if (iv->getNumIndices() == 1)
          fields.try_emplace(iv->getIndices()[0], iv->getInsertedValueOperand());
        agg = iv->getAggregateOperand();
      }
      for (auto &[i, v] : fields)
        addRegs(e, i, v);
    } else {
      continue;
    }
    if (f->size() > 1)
      e.cond = pathCondition(&bb, p);
    auto anc = ancestors(&bb);
    for (llvm::BasicBlock *b2 : anc)
      if (auto *br = llvm::dyn_cast<llvm::BranchInst>(b2->getTerminator());
          br && br->isConditional())
        p.inputs(br->getCondition(), e.baseInputs);
    for (llvm::BasicBlock &b2 : *f) {
      if (!anc.count(&b2))
        continue;
      for (llvm::Instruction &inst : b2)
        if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&inst)) {
          if (!opts.keepStack && p.onStack(st->getPointerOperand()))
            continue;
          llvm::Type *t = st->getValueOperand()->getType();
          unsigned bits = t->isIntegerTy() ? t->getIntegerBitWidth() : 64;
          p.inputs(st->getPointerOperand(), e.baseInputs);
          p.inputs(st->getValueOperand(), e.baseInputs);
          e.stores.push_back(p.storePlace(st->getPointerOperand(), bits) + " = " +
                             p.expr(st->getValueOperand()));
        }
    }
    s.exits.push_back(std::move(e));
  }
  if (s.exits.empty())
    s.error = "no exit found";
  rehash(s);
  // Behaviour: the same random entry states and memory for every handler.
  if (s.error.empty()) {
    std::string effects;
    std::vector<std::string> regs(arch.memIdx);
    for (unsigned t = 0; t < opts.trials; ++t) {
      std::vector<llvm::APInt> args;
      unsigned k = 0;
      for (llvm::Argument &a : f->args()) {
        unsigned w = a.getType()->isIntegerTy() ? a.getType()->getIntegerBitWidth() : 64;
        args.push_back(entryValue(t, k++, w));
      }
      // Every other run over sparse memory: zero tests go both ways.
      IRRun run = runIR(*f, args, mix64(t + 1001), t % 2 == 1, [&](llvm::Value *ptr) {
        return opts.keepStack || !p.onStack(ptr);
      });
      if (!run.ok) {
        s.behaviourNote = run.error;
        break;
      }
      HandlerRun hr;
      hr.returned = run.returned;
      hr.target = run.target;
      for (auto &st : run.stores)
        hr.stores.push_back({st.addr, st.value});
      for (auto &v : run.state)
        hr.state.push_back(v.getBitWidth() <= 64 ? v.getZExtValue() : v.trunc(64).getZExtValue());
      s.runs.push_back(std::move(hr));
      effects += run.returned ? "R" : "J" + llvm::utohexstr(run.target);
      for (auto &st : run.stores)
        effects += "|" + llvm::utohexstr(st.addr) + ":" + std::to_string(st.bits) + "=" +
                   llvm::toString(st.value, 16, false);
      effects += "\n";
      for (unsigned i = 0; i < arch.memIdx && i < run.state.size(); ++i)
        regs[i] += llvm::toString(run.state[i], 16, false) + ",";
    }
    if (!s.behaviourNote.empty())
      s.runs.clear();
    if (s.behaviourNote.empty()) {
      s.effectHash = llvm::xxh3_64bits(effects) | 1;
      for (auto &x : regs)
        s.regHash.push_back(llvm::xxh3_64bits(x));
    }
  }
  return s;
}

} // namespace

std::string HandlerSummary::text() const {
  std::string out = "handler 0x" + llvm::utohexstr(addr, true) + " (" +
                    std::to_string(instructions) + " instructions, summary " +
                    llvm::utohexstr(hash, true) + ", shape " +
                    llvm::utohexstr(shapeHash, true) +
                    (behaviour ? ", behaviour " + llvm::utohexstr(behaviour, true)
                               : ", no behaviour: " + (behaviourNote.empty() ? std::string("not run") : behaviourNote)) +
                    ")\n";
  if (!hostReads.empty()) {
    out += "  reads host registers:";
    for (auto &r : hostReads)
      out += " " + r;
    out += "\n";
  }
  if (!error.empty())
    return out + "  error: " + error + "\n";
  for (const HandlerExit &e : exits) {
    out += "  exit " + e.kind;
    if (!e.cond.empty())
      out += " if " + e.cond;
    if (!e.next.empty())
      out += " -> " + e.next;
    out += "\n";
    for (auto &x : e.regs)
      out += "    " + x + "\n";
    for (auto &x : e.stores)
      out += "    " + x + "\n";
  }
  return out;
}

std::vector<HandlerSummary>
service::summarizeHandlers(const BinaryImage &image,
                           const std::vector<uint64_t> &addrs,
                           const HandlerSummaryOptions &opts,
                           std::vector<std::string> *liveNames,
                           VMShape *shape) {
  std::vector<HandlerSummary> out(addrs.size());
  common::Arch a;
  std::string abi;
  switch (image.arch()) {
  case BinaryImage::Arch::AArch64: a = common::Arch::AArch64; abi = "aapcs64"; break;
  case BinaryImage::Arch::X86_32: a = common::Arch::X86_32; abi = "cdecl"; break;
  case BinaryImage::Arch::ARM: a = common::Arch::ARM; abi = "aapcs"; break;
  default: a = common::Arch::X86_64; abi = image.isPE() ? "win64" : "sysv"; break;
  }
  const common::ArchInfo &arch = common::archInfo(a);
  initializeLiftPipeline();
  unsigned n = opts.threads ? opts.threads : std::max(1u, std::thread::hardware_concurrency());
  n = std::min<unsigned>(n, std::max<size_t>(1, addrs.size()));
  auto stops = std::make_shared<const std::set<uint64_t>>(
      opts.handlers.empty() ? std::set<uint64_t>(addrs.begin(), addrs.end())
                            : opts.handlers);
  std::atomic<size_t> next{0};
  auto work = [&] {
    for (size_t i; (i = next++) < addrs.size();) {
      if (opts.cancel && opts.cancel->load())
        return;
      out[i] = summarizeOne(image, addrs[i], arch, opts, abi, stops);
    }
  };
  std::vector<std::thread> pool;
  for (unsigned t = 1; t < n; ++t)
    pool.emplace_back(work);
  work();
  for (auto &t : pool)
    t.join();
  // The VM's state: registers that most dispatching handlers read in what
  // they do (stores, dispatch target, conditions): its instruction
  // pointer, its context.
  std::map<unsigned, unsigned> readBy;
  unsigned dispatching = 0;
  for (const HandlerSummary &s : out) {
    std::set<unsigned> in;
    bool dispatches = false;
    for (const HandlerExit &e : s.exits) {
      in.insert(e.baseInputs.begin(), e.baseInputs.end());
      dispatches |= !e.targetInputs.empty();
    }
    if (!dispatches)
      continue;
    ++dispatching;
    for (unsigned i : in)
      ++readBy[i];
  }
  std::set<unsigned> live;
  for (auto &[i, n] : readBy)
    if (2 * n > dispatching && i < arch.memIdx)
      live.insert(i);
  for (HandlerSummary &s : out) {
    std::set<unsigned> host;
    for (HandlerExit &e : s.exits) {
      for (unsigned i : e.baseInputs)
        if (!live.count(i) && i < arch.memIdx)
          host.insert(i);
      if (!opts.liveOnly)
        continue;
      HandlerExit kept = e;
      kept.regs.clear();
      kept.regIndex.clear();
      kept.regInputs.clear();
      for (size_t k = 0; k < e.regIndex.size(); ++k)
        if (live.count(e.regIndex[k])) {
          kept.regs.push_back(e.regs[k]);
          kept.regIndex.push_back(e.regIndex[k]);
          kept.regInputs.push_back(e.regInputs[k]);
        }
      e = std::move(kept);
    }
    for (unsigned i : host)
      s.hostReads.push_back(arch.valueName(i));
    rehash(s);
    if (s.effectHash) {
      std::string b = llvm::utohexstr(s.effectHash);
      for (unsigned i : live)
        if (i < s.regHash.size())
          b += "," + llvm::utohexstr(s.regHash[i]);
      s.behaviour = llvm::xxh3_64bits(b) | 1;
    }
  }
  if (liveNames)
    for (unsigned i : live)
      liveNames->push_back(arch.valueName(i));
  if (!shape)
    return out;
  for (unsigned i : live)
    shape->stateRegs.push_back(arch.valueName(i));
  // The instruction pointer: the state register most handlers change.
  std::map<unsigned, unsigned> changedBy;
  for (const HandlerSummary &s : out) {
    std::set<unsigned> ch;
    for (const HandlerExit &e : s.exits)
      ch.insert(e.regIndex.begin(), e.regIndex.end());
    for (unsigned i : ch)
      if (live.count(i))
        ++changedBy[i];
  }
  int vip = -1;
  for (auto &[i, n] : changedBy)
    if (vip < 0 || n > changedBy[unsigned(vip)])
      vip = int(i);
  // The key slot: a place at state register + offset that most handlers
  // store to and read in their dispatch target.
  std::map<std::pair<unsigned, int64_t>, unsigned> storedBy;
  unsigned withRuns = 0;
  for (const HandlerSummary &s : out) {
    if (s.runs.empty())
      continue;
    ++withRuns;
    std::set<std::pair<unsigned, int64_t>> here;
    for (size_t t = 0; t < s.runs.size(); ++t)
      for (const auto &st : s.runs[t].stores)
        for (unsigned r : live) {
          int64_t d = int64_t(st.addr - entryValue(unsigned(t), r, 64).getZExtValue());
          if (d > -0x10000 && d < 0x10000)
            here.insert({r, d});
        }
    for (auto &x : here)
      ++storedBy[x];
  }
  std::vector<std::pair<unsigned, std::pair<unsigned, int64_t>>> cand;
  for (auto &[k, n] : storedBy)
    if (2 * n > withRuns && int(k.first) != vip)
      cand.push_back({n, k});
  std::sort(cand.rbegin(), cand.rend());
  int ctx = -1;
  bool hasKey = false;
  int64_t keyOff = 0;
  for (auto &[n, k] : cand) {
    // Read by the dispatch target: printed as [(reg + 0xK)] there.
    std::string pat = "[(" + arch.valueName(k.first) + " + 0x" + llvm::utohexstr(uint64_t(k.second), true) + ")]";
    unsigned inTarget = 0, dispatching = 0;
    for (const HandlerSummary &s : out)
      for (const HandlerExit &e : s.exits)
        if (e.kind == "dispatch") {
          ++dispatching;
          if (e.next.find(pat) != std::string::npos)
            ++inTarget;
          break;
        }
    if (2 * inTarget > dispatching) {
      ctx = int(k.first);
      hasKey = true;
      keyOff = k.second;
      shape->keyStoredBy = n;
      break;
    }
  }
  if (ctx < 0)
    for (unsigned i : live)
      if (int(i) != vip) {
        ctx = int(i);
        break;
      }
  shape->vip = vip >= 0 ? arch.valueName(unsigned(vip)) : "";
  shape->ctx = ctx >= 0 ? arch.valueName(unsigned(ctx)) : "";
  shape->hasKey = hasKey;
  shape->keyOffset = keyOff;
  // Operation: the runs without the key update and the target it decodes;
  // key update: what the key slot holds after the run.
  std::map<uint64_t, std::vector<size_t>> byOp;
  for (size_t h = 0; h < out.size(); ++h) {
    HandlerSummary &s = out[h];
    if (s.runs.empty())
      continue;
    std::string op, key;
    for (size_t t = 0; t < s.runs.size(); ++t) {
      const HandlerRun &r = s.runs[t];
      uint64_t keyAddr = hasKey ? entryValue(unsigned(t), unsigned(ctx), 64).getZExtValue() + uint64_t(keyOff) : 0;
      op += r.returned ? "R" : "J";
      std::string k = "-";
      for (const auto &st : r.stores) {
        if (hasKey && st.addr == keyAddr) {
          k = llvm::toString(st.value, 16, false);
          continue;
        }
        op += "|" + llvm::utohexstr(st.addr) + "=" + llvm::toString(st.value, 16, false);
      }
      for (unsigned i : live)
        if (i < r.state.size())
          op += "," + llvm::utohexstr(r.state[i]);
      op += "\n";
      key += k + ",";
    }
    s.operation = llvm::xxh3_64bits(op) | 1;
    s.keyUpdate = llvm::xxh3_64bits(key) | 1;
    byOp[s.operation].push_back(h);
  }
  for (auto &[hsh, idx] : byOp) {
    VMOperation o;
    o.hash = hsh;
    o.members = idx;
    std::set<uint64_t> keys;
    for (size_t i : idx)
      keys.insert(out[i].keyUpdate);
    o.keySchedules = unsigned(keys.size());
    shape->operations.push_back(std::move(o));
  }
  std::stable_sort(shape->operations.begin(), shape->operations.end(),
                   [](const VMOperation &x, const VMOperation &y) { return x.members.size() > y.members.size(); });
  if (!opts.nameOperations)
    return out;
  // Names: the smallest handler of each operation, with MBA and the VM's
  // names, its exits in one line (key update and decoded target left out).
  HandlerSummaryOptions no = opts;
  no.mba = true;
  no.vipIdx = vip;
  no.ctxIdx = ctx;
  no.namingKey = hasKey;
  no.namingKeyOffset = keyOff;
  no.trials = 0;
  std::vector<size_t> reps;
  for (VMOperation &o : shape->operations) {
    size_t best = o.members[0];
    for (size_t i : o.members)
      if (out[i].instructions < out[best].instructions)
        best = i;
    reps.push_back(best);
  }
  std::atomic<size_t> nextRep{0};
  auto nameWork = [&] {
    for (size_t k; (k = nextRep++) < reps.size();) {
      if (opts.cancel && opts.cancel->load())
        return;
      HandlerSummary r = summarizeOne(image, addrs[reps[k]], arch, no, abi, stops);
      std::string name;
      for (const HandlerExit &e : r.exits) {
        std::string part;
        if (!e.cond.empty() && r.exits.size() > 1)
          part += "if " + e.cond + ": ";
        if (e.kind == "return")
          part += "exit the VM; ";
        for (size_t i = 0; i < e.regs.size(); ++i)
          if (live.count(e.regIndex[i]))
            part += e.regs[i] + "; ";
        for (auto &st : e.stores)
          if (!llvm::StringRef(st).starts_with("key"))
            part += st + "; ";
        if (!name.empty())
          name += " | ";
        name += part.empty() ? "(nothing)" : part.substr(0, part.size() - 2);
      }
      shape->operations[k].name = r.error.empty() ? name : "(" + r.error + ")";
    }
  };
  {
    std::vector<std::thread> pool2;
    for (unsigned t = 1; t < n; ++t)
      pool2.emplace_back(nameWork);
    nameWork();
    for (auto &t : pool2)
      t.join();
  }
  return out;
}
