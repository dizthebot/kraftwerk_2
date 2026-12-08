//===- LoopEvaluation.cpp - Loops computed at lift time -------------------===//
//
// An interpreter over the loop's LLVM IR. Abstract values: a constant, a
// pointer (a base from outside the loop plus a constant offset, also as an
// integer after ptrtoint), a value from outside the loop passed through
// unchanged, or unknown. Stores are kept per (base, offset); loads read
// them, else the image for constant addresses. On leaving the loop, the
// preheader branches to the exit with the final stores and the values used
// after the loop in their place; the loop blocks become unreachable and
// the next optimization removes them.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/LoopEvaluation.h"
#include "kraftwerk/Support/BinaryImage.h"

#include "llvm/Analysis/ConstantFolding.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/FormatVariadic.h"

#include <functional>
#include <map>

using namespace llvm;
using kraftwerk::BinaryImage;

namespace {

struct AV {
  enum Kind { Unknown, Const, Ptr, Outside } kind = Unknown;
  Constant *c = nullptr;   // Const
  Value *base = nullptr;   // Ptr: pointer from outside the loop; Outside: the value
  int64_t off = 0;         // Ptr
  bool asInt = false;      // Ptr after ptrtoint
  static AV unknown() { return AV(); }
  static AV constant(Constant *k) {
    AV a;
    a.kind = Const;
    a.c = k;
    return a;
  }
  static AV pointer(Value *b, int64_t o, bool i) {
    AV a;
    a.kind = Ptr;
    a.base = b;
    a.off = o;
    a.asInt = i;
    return a;
  }
  static AV outside(Value *v) {
    AV a;
    a.kind = Outside;
    a.base = v;
    return a;
  }
};

struct Abort {};

class LoopRunner {
public:
  LoopRunner(Loop &l, const BinaryImage &img, const DataLayout &dl)
      : L(l), image(img), DL(dl) {}

  /// Runs the loop; false if it cannot be computed (nothing changed).
  bool run(std::string &why) {
    BasicBlock *pre = L.getLoopPreheader();
    if (!pre) {
      why = "no preheader";
      return false;
    }
    BasicBlock *prev = pre, *cur = L.getHeader();
    uint64_t steps = 0;
    while (L.contains(cur)) {
      // Phis at once, from the edge taken.
      std::vector<std::pair<PHINode *, AV>> phis;
      for (PHINode &p : cur->phis())
        phis.push_back({&p, value(p.getIncomingValueForBlock(prev))});
      for (auto &[p, v] : phis)
        vals[p] = v;
      BasicBlock *next = nullptr;
      for (Instruction &i : *cur) {
        if (isa<PHINode>(i))
          continue;
        if (++steps > kMaxSteps) {
          why = "too many steps";
          return false;
        }
        if (!step(i, next, why))
          return false;
        if (next)
          break;
      }
      if (!next) {
        why = "block without a branch";
        return false;
      }
      prev = cur;
      cur = next;
      ++blocks;
    }
    exitFrom = prev;
    exitTo = cur;
    return true;
  }

  /// Replaces the loop by its outcome; false (nothing changed) if a value
  /// used after it is unknown.
  bool commit(std::string &why) {
    BasicBlock *pre = L.getLoopPreheader();
    // The blocks still reachable once the preheader goes to the exit taken
    // (uses behind the loop's other exits need no value).
    SmallPtrSet<BasicBlock *, 32> reach;
    {
      SmallVector<BasicBlock *, 32> work{&pre->getParent()->getEntryBlock()};
      while (!work.empty()) {
        BasicBlock *bb = work.pop_back_val();
        if (L.contains(bb) || !reach.insert(bb).second)
          continue;
        if (bb == pre) {
          work.push_back(exitTo);
          continue;
        }
        for (BasicBlock *sb : successors(bb))
          work.push_back(sb);
      }
    }
    // Everything the rewrite needs, checked first.
    std::vector<std::pair<Instruction *, AV>> live;
    for (BasicBlock *bb : L.blocks())
      for (Instruction &i : *bb) {
        bool usedOutside = false;
        for (Use &u : i.uses()) {
          auto *ui = cast<Instruction>(u.getUser());
          if (L.contains(ui->getParent()) || !reach.count(ui->getParent()))
            continue;
          if (auto *p = dyn_cast<PHINode>(ui); p && L.contains(p->getIncomingBlock(u)))
            continue; // an edge that disappears (the one taken: exitPhis)
          usedOutside = true;
        }
        if (!usedOutside)
          continue;
        auto it = vals.find(&i);
        if (it == vals.end() || it->second.kind == AV::Unknown) {
          why = "a value used after the loop is unknown";
          if (getenv("KRAFTWERK_DEBUG_LOOPS")) {
            raw_string_ostream os(why);
            os << ": " << i;
            for (Use &u : i.operands())
              os << "\n    operand " << *u.get() << " kind " << int(value(u.get()).kind);
          }
          return false;
        }
        live.push_back({&i, it->second});
      }
    for (auto &[k, s] : mem)
      if (s.v.kind == AV::Unknown) {
        why = "the loop stores an unknown value";
        return false;
      }
    std::vector<std::pair<PHINode *, AV>> exitPhis;
    for (PHINode &p : exitTo->phis()) {
      AV v = value(p.getIncomingValueForBlock(exitFrom));
      if (v.kind == AV::Unknown) {
        why = "a value leaving the loop is unknown";
        if (getenv("KRAFTWERK_DEBUG_LOOPS")) {
          raw_string_ostream os(why);
          os << ": " << p << " from " << exitFrom->getName() << ": " << *p.getIncomingValueForBlock(exitFrom);
          if (auto *iv = dyn_cast<Instruction>(p.getIncomingValueForBlock(exitFrom)))
            for (Use &u : iv->operands())
              os << "\n    operand " << *u.get() << " kind " << int(value(u.get()).kind);
        }
        return false;
      }
      exitPhis.push_back({&p, v});
    }

    // Whether a value can be rebuilt in the preheader with type `ty`.
    auto canMake = [&](const AV &v, Type *ty) {
      switch (v.kind) {
      case AV::Const:
        return v.c->getType() == ty || (ty->isPointerTy() && v.c->getType()->isIntegerTy());
      case AV::Outside:
        return v.base->getType() == ty;
      case AV::Ptr:
        return v.asInt ? ty->isIntegerTy() : ty->isPointerTy();
      case AV::Unknown:
        break;
      }
      return false;
    };
    for (auto &[k, sl] : mem)
      if (!canMake(sl.v, sl.ty)) {
        why = "a stored value cannot be rebuilt";
        return false;
      }
    for (auto &[i, v] : live)
      if (!canMake(v, i->getType())) {
        why = "a value used after the loop cannot be rebuilt";
        return false;
      }
    for (auto &[p, v] : exitPhis)
      if (!canMake(v, p->getType())) {
        why = "an exit value cannot be rebuilt";
        return false;
      }

    IRBuilder<> b(pre->getTerminator());
    auto make = [&](const AV &v, Type *ty) -> Value * {
      switch (v.kind) {
      case AV::Const:
        if (v.c->getType() == ty)
          return v.c;
        if (ty->isPointerTy() && v.c->getType()->isIntegerTy())
          return ConstantExpr::getIntToPtr(v.c, ty);
        return nullptr;
      case AV::Outside:
        return v.base->getType() == ty ? v.base : nullptr;
      case AV::Ptr: {
        Value *p = v.off ? b.CreateGEP(b.getInt8Ty(), v.base, b.getInt64(v.off)) : v.base;
        if (v.asInt)
          return ty->isIntegerTy() ? b.CreatePtrToInt(p, ty) : nullptr;
        return ty->isPointerTy() ? p : nullptr;
      }
      case AV::Unknown:
        break;
      }
      return nullptr;
    };
    // The last stores, in the order first made.
    std::vector<const std::pair<const MemKey, Slot> *> order;
    for (auto &e : mem)
      order.push_back(&e);
    std::sort(order.begin(), order.end(), [](auto *a, auto *b2) { return a->second.seq < b2->second.seq; });
    for (auto *e : order) {
      const MemKey &k = e->first;
      Value *addr = k.base ? (k.off ? b.CreateGEP(b.getInt8Ty(), k.base, b.getInt64(k.off)) : k.base)
                           : b.CreateIntToPtr(b.getInt64(uint64_t(k.off)), b.getPtrTy());
      Value *v = make(e->second.v, e->second.ty);
      if (!v) {
        why = "a stored value cannot be rebuilt";
        return false; // (nothing above has changed what runs yet)
      }
      b.CreateStore(v, addr);
    }
    for (auto &[i, v] : live) {
      Value *r = make(v, i->getType());
      if (!r) {
        why = "a value used after the loop cannot be rebuilt";
        return false;
      }
      i->replaceUsesWithIf(r, [&](Use &u) {
        auto *ui = cast<Instruction>(u.getUser());
        if (L.contains(ui->getParent()) || !reach.count(ui->getParent()))
          return false;
        if (auto *p = dyn_cast<PHINode>(ui))
          return !L.contains(p->getIncomingBlock(u));
        return true;
      });
    }
    for (auto &[p, v] : exitPhis) {
      Value *r = make(v, p->getType());
      if (!r) {
        why = "an exit value cannot be rebuilt";
        return false;
      }
      p->addIncoming(r, pre);
    }
    pre->getTerminator()->eraseFromParent();
    UncondBrInst::Create(exitTo, pre);
    return true;
  }

  unsigned blocks = 0;

private:
  static constexpr uint64_t kMaxSteps = 4'000'000;
  Loop &L;
  const BinaryImage &image;
  const DataLayout &DL;
  DenseMap<const Value *, AV> vals;
  struct MemKey {
    Value *base; // null: an absolute address (off)
    int64_t off;
    bool operator<(const MemKey &o) const {
      return base != o.base ? std::less<Value *>()(base, o.base) : off < o.off;
    }
  };
  struct Slot {
    unsigned size;
    Type *ty;
    AV v;
    unsigned seq;
  };
  std::map<MemKey, Slot> mem;
  unsigned seq = 0;
  bool storedThroughForeign = false;
  bool loadDebugged = false; // a store whose base may alias absolute addresses
  BasicBlock *exitFrom = nullptr, *exitTo = nullptr;

  AV value(Value *v) {
    if (auto *k = dyn_cast<Constant>(v)) {
      if (isa<GlobalValue>(k))
        return AV::pointer(k, 0, false);
      // inttoptr (constant) and other constant expressions fold.
      if (Constant *f = ConstantFoldConstant(k, DL))
        k = f;
      if (auto *ce = dyn_cast<ConstantExpr>(k)) {
        if (ce->getOpcode() == Instruction::IntToPtr)
          if (auto *ci = dyn_cast<ConstantInt>(ce->getOperand(0)))
            return AV::constant(ci); // an absolute address, as an integer
        return AV::unknown();
      }
      if (isa<UndefValue>(k))
        return AV::unknown();
      return AV::constant(k);
    }
    if (auto *i = dyn_cast<Instruction>(v); i && L.contains(i->getParent())) {
      auto it = vals.find(i);
      return it == vals.end() ? AV::unknown() : it->second;
    }
    // From outside the loop: a pointer as its object plus a constant
    // offset (stack + 0xff00 is the stack's), so stores through it are
    // known to be local and slots compare equal.
    if (v->getType()->isPointerTy()) {
      APInt off(64, 0);
      Value *base = v->stripAndAccumulateConstantOffsets(DL, off, /*AllowNonInbounds=*/true);
      return AV::pointer(base, off.getSExtValue(), false);
    }
    return AV::outside(v);
  }

  static bool isLocal(const Value *base) {
    return base && isa<AllocaInst>(base->stripPointerCasts());
  }

  /// An absolute address from an abstract value (constant integer or an
  /// inttoptr'd constant).
  static std::optional<uint64_t> absolute(const AV &a) {
    if (a.kind != AV::Const)
      return std::nullopt;
    if (auto *ci = dyn_cast<ConstantInt>(a.c))
      return ci->getZExtValue();
    return std::nullopt;
  }

  Constant *imageConstant(uint64_t addr, Type *ty) {
    uint64_t n = DL.getTypeStoreSize(ty);
    if (!n || n > 16)
      return nullptr;
    ArrayRef<uint8_t> bytes = image.isSnapshot() ? image.mappedBytes(addr, n) : image.readOnlyBytes(addr, n);
    if (bytes.size() != n)
      return nullptr;
    APInt v(unsigned(n * 8), 0);
    for (uint64_t k = 0; k < n; ++k)
      v |= APInt(unsigned(n * 8), bytes[k]) << unsigned(8 * k);
    Constant *ci = ConstantInt::get(ty->getContext(), v);
    if (ty->isIntegerTy())
      return ci;
    if (ty->isPointerTy())
      return nullptr;
    return ConstantFoldCastOperand(Instruction::BitCast, ci, ty, DL);
  }

  bool step(Instruction &i, BasicBlock *&next, std::string &why) {
    if (auto *ub = dyn_cast<UncondBrInst>(&i)) {
      next = ub->getSuccessor(0);
      return true;
    }
    if (auto *br = dyn_cast<CondBrInst>(&i)) {
      AV c = value(br->getCondition());
      auto *ci = c.kind == AV::Const ? dyn_cast<ConstantInt>(c.c) : nullptr;
      if (!ci) {
        why = "a branch depends on an unknown value";
        if (getenv("KRAFTWERK_DEBUG_LOOPS")) {
          std::string t;
          raw_string_ostream os(t);
          os << ": " << *br->getCondition();
          if (auto *ci2 = dyn_cast<Instruction>(br->getCondition()))
            for (Use &u : ci2->operands()) {
              AV x = value(u.get());
              os << "\n    operand " << *u.get() << " kind " << int(x.kind);
              // Two levels of an outside operand's definition.
              std::function<void(Value *, int)> show = [&](Value *v, int d) {
                auto *iv = dyn_cast<Instruction>(v);
                if (!iv || d > 4)
                  return;
                for (Use &w : iv->operands()) {
                  os << "\n      " << std::string(d * 2, ' ') << *w.get();
                  show(w.get(), d + 1);
                }
              };
              show(u.get(), 0);
            }
          why += t;
        }
        return false;
      }
      next = br->getSuccessor(ci->isOne() ? 0 : 1);
      return true;
    }
    if (auto *sw = dyn_cast<SwitchInst>(&i)) {
      AV c = value(sw->getCondition());
      auto *ci = c.kind == AV::Const ? dyn_cast<ConstantInt>(c.c) : nullptr;
      if (!ci) {
        why = "a switch depends on an unknown value";
        return false;
      }
      next = sw->findCaseValue(ci)->getCaseSuccessor();
      return true;
    }
    if (isa<ReturnInst, UnreachableInst, IndirectBrInst, InvokeInst, CallBrInst>(&i)) {
      why = "the loop leaves the function";
      return false;
    }
    if (auto *st = dyn_cast<StoreInst>(&i)) {
      if (st->isVolatile() || st->isAtomic()) {
        why = "a volatile store";
        return false;
      }
      AV a = value(st->getPointerOperand());
      MemKey k;
      if (a.kind == AV::Ptr && !a.asInt)
        k = {a.base, a.off};
      else if (auto abs = absolute(a))
        k = {nullptr, int64_t(*abs)};
      else {
        why = "a store to an unknown address";
        return false;
      }
      if (k.base && !isLocal(k.base))
        storedThroughForeign = true;
      Type *ty = st->getValueOperand()->getType();
      unsigned size = unsigned(DL.getTypeStoreSize(ty));
      // Overlapping slots of another size: not modelled.
      for (auto &[mk, s] : mem)
        if (mk.base == k.base && mk.off != k.off && mk.off < k.off + int64_t(size) &&
            k.off < mk.off + int64_t(s.size)) {
          why = "overlapping stores";
          return false;
        }
      auto it = mem.find(k);
      if (it != mem.end() && it->second.size != size) {
        why = "overlapping stores";
        return false;
      }
      unsigned order = it != mem.end() ? it->second.seq : seq++;
      mem[k] = {size, ty, value(st->getValueOperand()), order};
      return true;
    }
    if (auto *ld = dyn_cast<LoadInst>(&i)) {
      if (ld->isVolatile() || ld->isAtomic()) {
        why = "a volatile load";
        return false;
      }
      AV a = value(ld->getPointerOperand());
      unsigned size = unsigned(DL.getTypeStoreSize(ld->getType()));
      std::optional<MemKey> k;
      if (a.kind == AV::Ptr && !a.asInt)
        k = MemKey{a.base, a.off};
      else if (auto abs = absolute(a))
        k = MemKey{nullptr, int64_t(*abs)};
      AV r = AV::unknown();
      if (k) {
        auto it = mem.find(*k);
        if (it != mem.end() && it->second.size == size && it->second.ty == ld->getType()) {
          r = it->second.v;
        } else {
          bool overlaps = false;
          for (auto &[mk, s] : mem)
            if (mk.base == k->base && mk.off < k->off + int64_t(size) && k->off < mk.off + int64_t(s.size))
              overlaps = true;
          if (!overlaps && !k->base && !storedThroughForeign)
            if (Constant *c = imageConstant(uint64_t(k->off), ld->getType()))
              r = AV::constant(c);
        }
      }
      if (r.kind == AV::Unknown && getenv("KRAFTWERK_DEBUG_LOOPS") && !loadDebugged) {
        loadDebugged = true;
        errs() << "  unknown load " << *ld << ": address kind " << int(a.kind)
               << (k ? " key ok" : " no key") << (k && !k->base ? " absolute 0x" + utohexstr(uint64_t(k->off)) : "")
               << (storedThroughForeign ? " (stored through a foreign base)" : "") << "\n";
      }
      vals[&i] = r;
      return true;
    }
    if (auto *c = dyn_cast<CallBase>(&i)) {
      if (auto *ii = dyn_cast<IntrinsicInst>(c)) {
        switch (ii->getIntrinsicID()) {
        case Intrinsic::assume:
        case Intrinsic::lifetime_start:
        case Intrinsic::lifetime_end:
        case Intrinsic::experimental_noalias_scope_decl:
          return true;
        default:
          break;
        }
        if (ii->isAssumeLikeIntrinsic())
          return true;
      }
      if (!c->getCalledFunction() || !canConstantFoldCallTo(c, c->getCalledFunction())) {
        why = "a call";
        return false;
      }
    }
    vals[&i] = evaluate(i);
    return true;
  }

  AV evaluate(Instruction &i) {
    // Pointers: offsets through GEPs, ptrtoint, add/sub of constants.
    if (auto *gep = dyn_cast<GetElementPtrInst>(&i)) {
      AV b = value(gep->getPointerOperand());
      APInt off(64, 0);
      SmallVector<Constant *, 4> idx;
      bool constIdx = true;
      for (Use &u : gep->indices()) {
        AV x = value(u.get());
        if (x.kind != AV::Const) {
          constIdx = false;
          break;
        }
        idx.push_back(x.c);
      }
      if (!constIdx)
        return AV::unknown();
      // Offset of the constant indices.
      SmallVector<Value *, 4> iv(idx.begin(), idx.end());
      int64_t delta = DL.getIndexedOffsetInType(gep->getSourceElementType(), iv);
      if (b.kind == AV::Ptr && !b.asInt)
        return AV::pointer(b.base, b.off + delta, false);
      if (auto abs = absolute(b))
        return AV::constant(ConstantInt::get(Type::getInt64Ty(i.getContext()), *abs + uint64_t(delta)));
      return AV::unknown();
    }
    if (auto *ci = dyn_cast<CastInst>(&i)) {
      AV a = value(ci->getOperand(0));
      if (a.kind == AV::Ptr) {
        if (isa<PtrToIntInst>(ci) && !a.asInt)
          return AV::pointer(a.base, a.off, true);
        if (isa<IntToPtrInst>(ci) && a.asInt)
          return AV::pointer(a.base, a.off, false);
        if (isa<BitCastInst>(ci) || isa<AddrSpaceCastInst>(ci))
          return a;
        return AV::unknown();
      }
      if (isa<IntToPtrInst>(ci) && a.kind == AV::Const)
        return a; // an absolute address stays an integer constant
      if (isa<PtrToIntInst>(ci) && a.kind == AV::Const) {
        if (auto *k = dyn_cast<ConstantInt>(a.c))
          return AV::constant(ConstantInt::get(ci->getType(), k->getValue().zextOrTrunc(ci->getType()->getIntegerBitWidth())));
        return AV::unknown();
      }
    }
    if (auto *bo = dyn_cast<BinaryOperator>(&i)) {
      AV x = value(bo->getOperand(0)), y = value(bo->getOperand(1));
      auto k = [](const AV &a) -> std::optional<int64_t> {
        if (a.kind == AV::Const)
          if (auto *c = dyn_cast<ConstantInt>(a.c); c && c->getBitWidth() <= 64)
            return c->getSExtValue();
        return std::nullopt;
      };
      if (x.kind == AV::Ptr && x.asInt) {
        if (bo->getOpcode() == Instruction::Add && k(y))
          return AV::pointer(x.base, x.off + *k(y), true);
        if (bo->getOpcode() == Instruction::Sub && k(y))
          return AV::pointer(x.base, x.off - *k(y), true);
        if (bo->getOpcode() == Instruction::Sub && y.kind == AV::Ptr && y.asInt && y.base == x.base)
          return AV::constant(ConstantInt::get(bo->getType(), uint64_t(x.off - y.off)));
      }
      if (y.kind == AV::Ptr && y.asInt && bo->getOpcode() == Instruction::Add && k(x))
        return AV::pointer(y.base, y.off + *k(x), true);
    }
    if (auto *ic = dyn_cast<ICmpInst>(&i)) {
      AV x = value(ic->getOperand(0)), y = value(ic->getOperand(1));
      if (x.kind == AV::Ptr && y.kind == AV::Ptr && x.base == y.base && x.asInt == y.asInt) {
        APInt a(64, uint64_t(x.off)), b(64, uint64_t(y.off));
        return AV::constant(ConstantInt::getBool(i.getContext(), ICmpInst::compare(a, b, ic->getPredicate())));
      }
    }
    if (auto *sel = dyn_cast<SelectInst>(&i)) {
      AV c = value(sel->getCondition());
      if (auto *ci = c.kind == AV::Const ? dyn_cast<ConstantInt>(c.c) : nullptr)
        return value(ci->isOne() ? sel->getTrueValue() : sel->getFalseValue());
      return AV::unknown();
    }
    if (auto *fr = dyn_cast<FreezeInst>(&i)) {
      AV a = value(fr->getOperand(0));
      return a;
    }
    // Everything else: all operands constant, folded.
    SmallVector<Constant *, 4> ops;
    for (Use &u : i.operands()) {
      if (isa<BasicBlock>(u.get()) || isa<Function>(u.get())) {
        if (auto *fn = dyn_cast<Function>(u.get())) {
          ops.push_back(fn);
          continue;
        }
        return AV::unknown();
      }
      AV a = value(u.get());
      if (a.kind != AV::Const)
        return AV::unknown();
      Constant *c = a.c;
      // An absolute address used as a pointer operand.
      if (u.get()->getType()->isPointerTy() && c->getType()->isIntegerTy())
        c = ConstantExpr::getIntToPtr(c, u.get()->getType());
      ops.push_back(c);
    }
    if (Constant *f = ConstantFoldInstOperands(&i, ops, DL)) {
      if (isa<UndefValue>(f))
        return AV::unknown();
      if (auto *ce = dyn_cast<ConstantExpr>(f)) {
        if (ce->getOpcode() == Instruction::IntToPtr)
          if (auto *ci = dyn_cast<ConstantInt>(ce->getOperand(0)))
            return AV::constant(ci);
        return AV::unknown();
      }
      return AV::constant(f);
    }
    return AV::unknown();
  }
};

} // namespace

unsigned kraftwerk::service::evaluateConstantLoops(Module &m, const BinaryImage &image,
                                                   std::vector<std::string> *notes) {
  unsigned done = 0;
  for (Function &f : m) {
    if (f.isDeclaration())
      continue;
    // One loop at a time: the analyses are rebuilt after each change.
    for (bool changed = true; changed;) {
      changed = false;
      DominatorTree dt(f);
      LoopInfo li(dt);
      for (Loop *l : li) {
        LoopRunner r(*l, image, m.getDataLayout());
        std::string why;
        if (!r.run(why) || !r.commit(why)) {
          // KRAFTWERK_DEBUG_LOOPS=1: why a loop stays.
          static const bool debug = getenv("KRAFTWERK_DEBUG_LOOPS") != nullptr;
          if (debug)
            errs() << "loop " << l->getHeader()->getName() << " in " << f.getName() << ": " << why
                   << " (after " << r.blocks << " blocks)\n";
          continue;
        }
        ++done;
        if (notes)
          notes->push_back(formatv("loop at {0} computed at lift time ({1} blocks run)",
                                   l->getHeader()->getName().empty() ? std::string("?")
                                                                     : l->getHeader()->getName().str(),
                                   r.blocks)
                               .str());
        changed = true;
        break;
      }
    }
  }
  return done;
}
