//===- IREvaluator.cpp - Concrete runs of a lifted function ---------------===//
//
// Kraftwerk™ © 2026 Peter Garba
//
//===----------------------------------------------------------------------===//

#include "IREvaluator.h"

#include "llvm/ADT/DenseMap.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"

#include <map>
#include <unordered_map>

using namespace kraftwerk;
using namespace kraftwerk::service;
using llvm::APInt;

uint64_t service::mix64(uint64_t x) {
  x += 0x9e3779b97f4a7c15ULL;
  x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
  x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
  return x ^ (x >> 31);
}

namespace {

class Machine {
public:
  Machine(llvm::Function &f, uint64_t seed, bool sparse)
      : f(f), dl(f.getParent()->getDataLayout()), seed(seed), sparse(sparse) {}

  void fail(const std::string &why) {
    if (err.empty())
      err = why;
  }

  unsigned widthOf(llvm::Type *t) {
    if (t->isIntegerTy())
      return t->getIntegerBitWidth();
    if (!t->isPointerTy())
      fail("non-integer value");
    return 64;
  }

  APInt get(llvm::Value *v) {
    if (auto it = vals.find(v); it != vals.end())
      return it->second;
    if (auto *k = llvm::dyn_cast<llvm::ConstantInt>(v))
      return k->getValue();
    if (llvm::isa<llvm::ConstantPointerNull>(v))
      return APInt(64, 0);
    if (llvm::isa<llvm::UndefValue>(v)) // also poison: a fixed value
      return APInt(widthOf(v->getType()), 0);
    if (auto *ce = llvm::dyn_cast<llvm::ConstantExpr>(v)) {
      if (ce->isCast())
        return get(ce->getOperand(0)).zextOrTrunc(widthOf(ce->getType()));
      fail("constant expression");
      return APInt(widthOf(v->getType()), 0);
    }
    if (llvm::isa<llvm::GlobalValue>(v)) // stable per name
      return APInt(64, mix64(std::hash<std::string>()(v->getName().str())));
    fail("value without a definition");
    return APInt(widthOf(v->getType()), 0);
  }

  uint8_t byteAt(uint64_t a) {
    if (auto it = mem.find(a); it != mem.end())
      return it->second;
    uint64_t q = mix64((a & ~7ULL) ^ seed);
    if (sparse && (mix64(q) & 1))
      return 0;
    return uint8_t(q >> (8 * (a & 7)));
  }

  APInt load(uint64_t a, unsigned bits) {
    APInt v(bits, 0);
    for (unsigned i = 0; i * 8 < bits; ++i)
      v.insertBits(uint64_t(byteAt(a + i)), i * 8, std::min(8u, bits - i * 8));
    return v;
  }

  void store(uint64_t a, const APInt &v) {
    for (unsigned i = 0; i * 8 < v.getBitWidth(); ++i)
      mem[a + i] = uint8_t(v.extractBitsAsZExtValue(std::min(8u, v.getBitWidth() - i * 8), i * 8));
  }

  APInt intrinsic(llvm::CallInst *c, llvm::Intrinsic::ID id) {
    auto arg = [&](unsigned i) { return get(c->getArgOperand(i)); };
    switch (id) {
    case llvm::Intrinsic::fshl:
    case llvm::Intrinsic::fshr: {
      APInt a = arg(0), b = arg(1);
      unsigned w = a.getBitWidth();
      unsigned n = unsigned(arg(2).urem(APInt(arg(2).getBitWidth(), w)).getZExtValue());
      if (n == 0)
        return id == llvm::Intrinsic::fshl ? a : b;
      return id == llvm::Intrinsic::fshl ? (a.shl(n) | b.lshr(w - n))
                                         : (a.shl(w - n) | b.lshr(n));
    }
    case llvm::Intrinsic::bswap: return arg(0).byteSwap();
    case llvm::Intrinsic::bitreverse: return arg(0).reverseBits();
    case llvm::Intrinsic::ctpop: return APInt(arg(0).getBitWidth(), arg(0).popcount());
    case llvm::Intrinsic::ctlz: return APInt(arg(0).getBitWidth(), arg(0).countl_zero());
    case llvm::Intrinsic::cttz: return APInt(arg(0).getBitWidth(), arg(0).countr_zero());
    case llvm::Intrinsic::umin: return llvm::APIntOps::umin(arg(0), arg(1));
    case llvm::Intrinsic::umax: return llvm::APIntOps::umax(arg(0), arg(1));
    case llvm::Intrinsic::smin: return llvm::APIntOps::smin(arg(0), arg(1));
    case llvm::Intrinsic::smax: return llvm::APIntOps::smax(arg(0), arg(1));
    case llvm::Intrinsic::abs: return arg(0).abs();
    default:
      fail("intrinsic " + llvm::Intrinsic::getBaseName(id).str());
      return APInt(widthOf(c->getType()), 0);
    }
  }

  IRRun run(const std::vector<APInt> &args,
            llvm::function_ref<bool(llvm::Value *)> keepStore, unsigned maxSteps) {
    IRRun r;
    unsigned i = 0;
    for (llvm::Argument &a : f.args()) {
      if (i >= args.size())
        break;
      vals[&a] = args[i++].zextOrTrunc(a.getType()->isIntegerTy() ? a.getType()->getIntegerBitWidth() : 64);
    }
    llvm::DenseMap<llvm::BasicBlock *, unsigned> pos;
    for (llvm::BasicBlock &b : f)
      pos[&b] = unsigned(pos.size());
    llvm::BasicBlock *bb = &f.getEntryBlock(), *prev = nullptr;
    unsigned steps = 0;
    {
      while (true) {
        // Phis read the incoming values all at once.
        std::vector<std::pair<llvm::PHINode *, APInt>> phiVals;
        for (llvm::PHINode &phi : bb->phis()) {
          llvm::Value *in = prev ? phi.getIncomingValueForBlock(prev) : nullptr;
          if (!in) {
            fail("phi without an incoming value");
            break;
          }
          phiVals.push_back({&phi, get(in)});
        }
        for (auto &[phi, v] : phiVals)
          vals[phi] = v;
        llvm::BasicBlock *nextBB = nullptr;
        for (llvm::Instruction &inst : *bb) {
          if (llvm::isa<llvm::PHINode>(inst))
            continue;
          if (!err.empty())
            break;
          if (++steps > maxSteps) {
            fail("step budget");
            break;
          }
          if (!inst.getType()->isVoidTy() && !inst.getType()->isIntegerTy() &&
              !inst.getType()->isPointerTy() && !llvm::isa<llvm::InsertValueInst>(inst)) {
            fail("non-integer value");
            break;
          }
          if (auto *bo = llvm::dyn_cast<llvm::BinaryOperator>(&inst)) {
            APInt a = get(bo->getOperand(0)), b = get(bo->getOperand(1));
            unsigned w = a.getBitWidth();
            APInt v(w, 0);
            switch (bo->getOpcode()) {
            case llvm::Instruction::Add: v = a + b; break;
            case llvm::Instruction::Sub: v = a - b; break;
            case llvm::Instruction::Mul: v = a * b; break;
            case llvm::Instruction::And: v = a & b; break;
            case llvm::Instruction::Or: v = a | b; break;
            case llvm::Instruction::Xor: v = a ^ b; break;
            case llvm::Instruction::Shl: v = b.uge(w) ? APInt(w, 0) : a.shl(b); break;
            case llvm::Instruction::LShr: v = b.uge(w) ? APInt(w, 0) : a.lshr(b); break;
            case llvm::Instruction::AShr: v = b.uge(w) ? APInt(w, 0) : a.ashr(b); break;
            case llvm::Instruction::UDiv:
            case llvm::Instruction::SDiv:
            case llvm::Instruction::URem:
            case llvm::Instruction::SRem:
              if (b.isZero()) {
                fail("division by zero");
                break;
              }
              v = bo->getOpcode() == llvm::Instruction::UDiv   ? a.udiv(b)
                  : bo->getOpcode() == llvm::Instruction::SDiv ? a.sdiv(b)
                  : bo->getOpcode() == llvm::Instruction::URem ? a.urem(b)
                                                               : a.srem(b);
              break;
            default:
              fail(std::string("operation ") + bo->getOpcodeName());
            }
            vals[&inst] = v;
          } else if (auto *cmp = llvm::dyn_cast<llvm::ICmpInst>(&inst)) {
            vals[&inst] = APInt(1, llvm::ICmpInst::compare(get(cmp->getOperand(0)),
                                                           get(cmp->getOperand(1)),
                                                           cmp->getPredicate()));
          } else if (auto *sel = llvm::dyn_cast<llvm::SelectInst>(&inst)) {
            vals[&inst] = get(sel->getCondition()).getBoolValue() ? get(sel->getTrueValue())
                                                                  : get(sel->getFalseValue());
          } else if (auto *cast = llvm::dyn_cast<llvm::CastInst>(&inst)) {
            APInt a = get(cast->getOperand(0));
            unsigned w = widthOf(cast->getType());
            switch (cast->getOpcode()) {
            case llvm::Instruction::SExt: vals[&inst] = a.sext(w); break;
            case llvm::Instruction::ZExt:
            case llvm::Instruction::Trunc:
            case llvm::Instruction::IntToPtr:
            case llvm::Instruction::PtrToInt:
            case llvm::Instruction::BitCast: vals[&inst] = a.zextOrTrunc(w); break;
            default: fail(std::string("cast ") + cast->getOpcodeName());
            }
          } else if (auto *fr = llvm::dyn_cast<llvm::FreezeInst>(&inst)) {
            vals[&inst] = get(fr->getOperand(0));
          } else if (auto *ld = llvm::dyn_cast<llvm::LoadInst>(&inst)) {
            vals[&inst] = load(get(ld->getPointerOperand()).getZExtValue(), widthOf(ld->getType()));
          } else if (auto *st = llvm::dyn_cast<llvm::StoreInst>(&inst)) {
            uint64_t a = get(st->getPointerOperand()).getZExtValue();
            APInt v = get(st->getValueOperand());
            store(a, v);
            if (keepStore(st->getPointerOperand()))
              r.stores.push_back({a, v.getBitWidth(), v});
          } else if (auto *gep = llvm::dyn_cast<llvm::GetElementPtrInst>(&inst)) {
            llvm::SmallMapVector<llvm::Value *, APInt, 4> var;
            APInt off(64, 0);
            if (!llvm::cast<llvm::GEPOperator>(gep)->collectOffset(dl, 64, var, off)) {
              fail("address computation");
              break;
            }
            APInt v = get(gep->getPointerOperand()) + off;
            for (auto &[x, scale] : var)
              v += get(x).sextOrTrunc(64) * scale;
            vals[&inst] = v;
          } else if (auto *c = llvm::dyn_cast<llvm::CallInst>(&inst)) {
            llvm::Function *callee = c->getCalledFunction();
            if (callee && callee->getName() == "__kraftwerk_jump_indirect") {
              r.target = get(c->getArgOperand(0)).getZExtValue();
              for (unsigned k = 1; k < c->arg_size(); ++k)
                r.state.push_back(get(c->getArgOperand(k)));
              r.exitBlock = pos[bb];
              r.ok = err.empty();
              r.error = err;
              return r;
            }
            if (callee && callee->getIntrinsicID())
              vals[&inst] = intrinsic(c, callee->getIntrinsicID());
            else
              fail("call of " + (callee ? callee->getName().str() : std::string("a pointer")));
          } else if (llvm::isa<llvm::InsertValueInst>(inst)) {
            // read at the return
          } else if (auto *br = llvm::dyn_cast<llvm::BranchInst>(&inst)) {
            nextBB = br->isConditional() && !get(br->getCondition()).getBoolValue()
                         ? br->getSuccessor(1)
                         : br->getSuccessor(0);
          } else if (auto *sw = llvm::dyn_cast<llvm::SwitchInst>(&inst)) {
            APInt v = get(sw->getCondition());
            nextBB = sw->getDefaultDest();
            for (auto &cs : sw->cases())
              if (cs.getCaseValue()->getValue() == v)
                nextBB = cs.getCaseSuccessor();
          } else if (auto *ret = llvm::dyn_cast<llvm::ReturnInst>(&inst)) {
            std::map<unsigned, llvm::Value *> fields;
            llvm::Value *agg = ret->getReturnValue();
            while (auto *iv = llvm::dyn_cast_or_null<llvm::InsertValueInst>(agg)) {
              if (iv->getNumIndices() == 1)
                fields.try_emplace(iv->getIndices()[0], iv->getInsertedValueOperand());
              agg = iv->getAggregateOperand();
            }
            for (auto &[k, v] : fields) {
              if (r.state.size() <= k)
                r.state.resize(k + 1, APInt(1, 0));
              r.state[k] = get(v);
            }
            r.returned = true;
            r.exitBlock = pos[bb];
            r.ok = err.empty();
            r.error = err;
            return r;
          } else if (llvm::isa<llvm::UnreachableInst>(inst)) {
            fail("unreachable code reached");
          } else {
            fail(std::string("instruction ") + inst.getOpcodeName());
          }
        }
        if (!err.empty())
          break;
        if (!nextBB) {
          fail("block without a successor");
          break;
        }
        prev = bb;
        bb = nextBB;
      }
    }
    r.error = err;
    return r;
  }

private:
  llvm::Function &f;
  const llvm::DataLayout &dl;
  uint64_t seed;
  bool sparse;
  std::string err;
  llvm::DenseMap<llvm::Value *, APInt> vals;
  std::unordered_map<uint64_t, uint8_t> mem;
};

} // namespace

IRRun service::runIR(llvm::Function &f, const std::vector<APInt> &args,
                     uint64_t memorySeed, bool sparse,
                     llvm::function_ref<bool(llvm::Value *)> keepStore,
                     unsigned maxSteps) {
  return Machine(f, memorySeed, sparse).run(args, keepStore, maxSteps);
}
