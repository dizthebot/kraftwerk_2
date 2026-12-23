//===- PruneState.cpp - Drop state a calling convention makes dead --------===//
//
// x86-prune-state applies a calling convention (SysV or Win64) to lifted
// functions:
//
// - return: only the return registers (SysV rax, rdx, xmm0, xmm1; Win64
//   rax, xmm0), the callee-saved registers, rsp, the fs/gs bases and memory
//   are live; every other state value is replaced by mach.undef, so the
//   computations that only fed it disappear.
// - call: the callee reads only its argument registers (plus rax on SysV,
//   the vector-register count of variadic calls) and the callee-saved
//   registers, which it returns unchanged. Other operands become
//   mach.undef, and the callee-saved results are replaced by the operands.
//   An operand stays if the code needs the register's value after the call:
//   then the callee does hand it back (a compiler that sees the whole
//   program keeps values in volatile registers its callees do not touch).
//   So do those the callee is seen to read against the convention
//   (`kraftwerk.reads`, `kraftwerk.carries`, see SavedChanges.cpp).
// - jump_indirect through a fixed address (a tail call, see
//   PromoteStack.cpp): like a call's operands, since the target returns to
//   this function's caller.
// - jump_indirect through a function table (`load(base + k)` with base a
//   loaded pointer or an argument: vtables, JNIEnv, structs of callbacks)
//   where the stack pointer, and the link register on Arm, still hold their
//   entry values: a tail call. It becomes mach.call + return, so callers
//   see a call (typed by the JNI and import rules) and the return state
//   follows the convention. Jump tables (constant base, scaled index) stay.
//
// The lifted function then implements only the convention's contract:
// kraftwerk-difftest --abi compares just those registers.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Target/X86/Passes.h"

#include "kraftwerk/Dialect/Mach/MachOps.h"
#include "kraftwerk/Target/Common/ArchState.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/Func/IR/FuncOps.h"
#include "mlir/IR/Builders.h"
#include "mlir/IR/Matchers.h"
#include "mlir/Pass/Pass.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseSet.h"
#include "mlir/Interfaces/ControlFlowInterfaces.h"
#include <functional>

using namespace mlir;
using namespace kraftwerk;
using namespace kraftwerk::x86;

namespace {

  /// Peels zero extensions, truncations, low slices and Arm's interworking
  /// mask (and x, ~1).
static Value peel(Value v) {
    while (true) {
      Operation *d = v.getDefiningOp();
      if (!d)
        return v;
      if (isa<arith::ExtUIOp, arith::TruncIOp>(d)) {
        v = d->getOperand(0);
        continue;
      }
      if (auto sl = dyn_cast<mach::SliceOp>(d); sl && sl.getOffset() == 0) {
        v = sl.getInput();
        continue;
      }
      if (auto a = dyn_cast<arith::AndIOp>(d)) {
        APInt k;
        if (matchPattern(a.getRhs(), m_ConstantInt(&k)) &&
            k.getBitWidth() >= 2 && (~k).isOne()) {
          v = a.getLhs();
          continue;
        }
      }
      return v;
    }
  }

static void convertTableTailCalls(func::FuncOp fn,
                                    const common::ArchInfo &arch) {
    if (fn.getBody().empty())
      return;
    Block &entry = fn.getBody().front();
    // v is the entry value of state index i, also through merges where
    // every incoming value is.
    std::function<bool(Value, unsigned, llvm::DenseSet<Value> &)> entryValue =
        [&](Value v, unsigned i, llvm::DenseSet<Value> &seen) -> bool {
      v = peel(v);
      auto ba = dyn_cast<BlockArgument>(v);
      if (!ba)
        return false;
      if (ba.getOwner() == &entry)
        return ba.getArgNumber() == i;
      if (!seen.insert(v).second)
        return true; // a loop: the other incoming values decide
      Block *blk = ba.getOwner();
      if (blk->hasNoPredecessors())
        return false;
      for (auto it = blk->pred_begin(); it != blk->pred_end(); ++it) {
        auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator());
        if (!br)
          return false;
        Value in = br.getSuccessorOperands(it.getSuccessorIndex())
                       [ba.getArgNumber()];
        if (!in || !entryValue(in, i, seen))
          return false;
      }
      return true;
    };
    auto isEntryArg = [&](Value v, unsigned i) {
      llvm::DenseSet<Value> seen;
      return entryValue(v, i, seen);
    };
    SmallVector<mach::JumpIndirectOp> tails;
    fn.walk([&](mach::JumpIndirectOp j) {
      ValueRange st = j.getState();
      if (st.size() != arch.numValues ||
          !isEntryArg(peel(st[arch.spIdx]), arch.spIdx))
        return;
      if (arch.linkReg && !isEntryArg(st[*arch.linkReg], *arch.linkReg))
        return;
      Value tgt = peel(j.getTarget());
      // A pointer a call returned, or a function pointer argument: no
      // jump table either.
      if (auto r = dyn_cast<OpResult>(tgt);
          (r && isa<mach::CallOp>(r.getOwner())) ||
          (isa<BlockArgument>(tgt) &&
           cast<BlockArgument>(tgt).getOwner() == &entry)) {
        tails.push_back(j);
        return;
      }
      auto ld = tgt.getDefiningOp<mach::LoadOp>();
      if (!ld)
        return;
      Value a = peel(ld.getAddr());
      if (auto add = a.getDefiningOp<arith::AddIOp>()) {
        if (!matchPattern(add.getRhs(), m_Constant()))
          return;
        a = peel(add.getLhs());
      }
      // A loaded pointer (vtable, struct of callbacks, global handler
      // table), or a choice between loaded pointers (cmov), or an argument.
      auto loaded = [](Value v) { return bool(v.getDefiningOp<mach::LoadOp>()); };
      bool base = loaded(a) ||
                  (isa<BlockArgument>(a) &&
                   cast<BlockArgument>(a).getOwner() == &entry);
      if (auto sel = a.getDefiningOp<arith::SelectOp>())
        base = base || (loaded(peel(sel.getTrueValue())) &&
                        loaded(peel(sel.getFalseValue())));
      if (base)
        tails.push_back(j);
    });
    OpBuilder b(fn.getContext());
    for (mach::JumpIndirectOp j : tails) {
      b.setInsertionPoint(j);
      SmallVector<Value> state(j.getState());
      auto call = mach::CallOp::create(b, j.getLoc(), ValueRange(state).getTypes(),
                                       j.getTarget(), state);
      func::ReturnOp::create(b, j.getLoc(), call.getResults());
      j.erase();
    }
  }

struct TailCallsPass
    : PassWrapper<TailCallsPass, OperationPass<func::FuncOp>> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(TailCallsPass)
  StringRef getArgument() const override { return "x86-tail-calls"; }
  StringRef getDescription() const override {
    return "Indirect jumps through function tables with the stack and link "
           "register at their entry values become call + return";
  }
  void getDependentDialects(DialectRegistry &r) const override {
    r.insert<mach::MachDialect>();
  }
  void runOnOperation() override {
    func::FuncOp fn = getOperation();
    if (const common::ArchInfo *arch = common::archOf(fn))
      convertTableTailCalls(fn, *arch);
  }
};

/// The values something needs under a convention: what reaches a return's or
/// a call's live state, a branch condition, or an operation with an effect.
/// A call's result needs the register's value before the call as well.
/// `live`, and the registers the callee of `op` is seen to read.
static llvm::BitVector withReads(Operation *op, llvm::BitVector live) {
  if (auto reads = op->getAttrOfType<DenseI32ArrayAttr>("kraftwerk.reads"))
    for (int32_t i : reads.asArrayRef())
      if (unsigned(i) < live.size())
        live.set(unsigned(i));
  return live;
}

/// The registers result `i` of `call` comes from, besides itself.
static void forCarried(mach::CallOp call, unsigned i,
                       llvm::function_ref<void(unsigned)> with) {
  auto carries = call->getAttrOfType<DenseI32ArrayAttr>("kraftwerk.carries");
  if (!carries)
    return;
  ArrayRef<int32_t> pairs = carries.asArrayRef();
  for (size_t p = 0; p + 1 < pairs.size(); p += 2)
    if (unsigned(pairs[p]) == i && unsigned(pairs[p + 1]) < call.getArgs().size())
      with(unsigned(pairs[p + 1]));
}

class NeededValues {
public:
  NeededValues(func::FuncOp fn, const llvm::BitVector &liveAtReturn,
               const llvm::BitVector &liveAtCall, unsigned numValues) {
    fn.walk([&](Operation *op) {
      auto state = [&](OperandRange vals, const llvm::BitVector *live) {
        for (auto [i, v] : llvm::enumerate(vals))
          if (!live || i >= numValues || live->test(i))
            need(v);
      };
      if (auto ret = dyn_cast<func::ReturnOp>(op)) {
        state(ret.getOperands(), &liveAtReturn);
      } else if (auto call = dyn_cast<mach::CallOp>(op)) {
        need(call.getTarget());
        llvm::BitVector live = withReads(call, liveAtCall);
        state(call.getArgs(), &live);
      } else if (auto br = dyn_cast<BranchOpInterface>(op)) {
        llvm::BitVector forwarded(op->getNumOperands());
        for (unsigned s = 0; s < op->getNumSuccessors(); ++s) {
          OperandRange vals = br.getSuccessorOperands(s).getForwardedOperands();
          if (!vals.empty())
            forwarded.set(vals.getBeginOperandIndex(),
                          vals.getBeginOperandIndex() + vals.size());
        }
        for (unsigned i = 0; i < op->getNumOperands(); ++i)
          if (!forwarded[i])
            need(op->getOperand(i));
      } else if (op != fn && (op->hasTrait<OpTrait::IsTerminator>() ||
                              !isMemoryEffectFree(op))) {
        state(op->getOperands(), nullptr);
      }
    });
    while (!work.empty())
      follow(work.pop_back_val());
  }
  bool contains(Value v) const { return needed.contains(v); }

private:
  void need(Value v) {
    if (v && needed.insert(v).second)
      work.push_back(v);
  }
  void follow(Value v) {
    if (auto arg = dyn_cast<BlockArgument>(v)) {
      Block *b = arg.getOwner();
      for (auto it = b->pred_begin(); it != b->pred_end(); ++it)
        if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
          need(br.getSuccessorOperands(it.getSuccessorIndex())
                   [arg.getArgNumber()]);
      return;
    }
    Operation *op = v.getDefiningOp();
    if (auto call = dyn_cast<mach::CallOp>(op)) {
      const unsigned i = cast<OpResult>(v).getResultNumber();
      need(call.getArgs()[i]);
      forCarried(call, i, [&](unsigned from) { need(call.getArgs()[from]); });
    } else
      for (Value o : op->getOperands())
        need(o);
  }

  llvm::DenseSet<Value> needed;
  SmallVector<Value> work;
};

struct PruneStatePass
    : PassWrapper<PruneStatePass, OperationPass<func::FuncOp>> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(PruneStatePass)

  PruneStatePass() = default;
  PruneStatePass(const PruneStatePass &other) : PassWrapper(other) {}
  explicit PruneStatePass(Convention c) {
    convention = common::conventionName(c).str();
  }

  StringRef getArgument() const override { return "x86-prune-state"; }
  StringRef getDescription() const override {
    return "Drop machine state that a calling convention makes dead";
  }
  void getDependentDialects(DialectRegistry &r) const override {
    r.insert<mach::MachDialect>();
  }

  Option<std::string> convention{
      *this, "convention", llvm::cl::desc("sysv, win64 or aapcs64"),
      llvm::cl::init("sysv")};

  void runOnOperation() override {
    func::FuncOp fn = getOperation();
    auto conv = common::parseConvention(convention);
    if (!conv || *conv == Convention::None) {
      fn.emitError("x86-prune-state needs convention=sysv, win64 or aapcs64");
      return signalPassFailure();
    }
    const common::ArchInfo *arch = common::archOf(fn);
    if (fn.isExternal() || !arch ||
        arch->arch != *common::conventionArch(*conv))
      return;
    ConventionInfo info = conventionInfo(*conv);
    const unsigned n = arch->numValues;
    llvm::BitVector liveAtReturn = info.calleeSaved;
    liveAtReturn |= info.calleeSavedLow64;
    liveAtReturn |= info.returned;
    llvm::BitVector liveAtCall = info.calleeSaved;
    liveAtCall |= info.calleeSavedLow64;
    liveAtCall |= info.arguments;

    OpBuilder b(fn.getContext());
    auto undefize = [&](Operation *op, unsigned first,
                        const llvm::BitVector &live) {
      b.setInsertionPoint(op);
      for (unsigned i = 0; i < n; ++i) {
        if (live[i])
          continue;
        OpOperand &o = op->getOpOperand(first + i);
        if (o.get().getDefiningOp<mach::UndefOp>())
          continue;
        o.set(mach::UndefOp::create(b, op->getLoc(), o.get().getType()));
      }
    };

    fn.walk([&](mach::CallOp call) {
      bool presRet = call->hasAttr("kraftwerk.preserves_ret");
      auto changes = call->getAttrOfType<DenseI32ArrayAttr>("kraftwerk.changes");
      for (unsigned i = 0; i < n; ++i) {
        if (changes && llvm::is_contained(changes.asArrayRef(), int32_t(i)))
          continue; // the callee does not keep it
        if ((info.calleeSaved[i] || (presRet && info.returned[i])) &&
            i != arch->spIdx && i != arch->memIdx) {
          call.getResult(i).replaceAllUsesWith(call.getArgs()[i]);
        } else if (info.calleeSavedLow64[i]) {
          SmallVector<mach::SliceOp, 4> lowSlices;
          for (Operation *u : call.getResult(i).getUsers())
            if (auto sl = dyn_cast<mach::SliceOp>(u);
                sl && sl.getOffset() == 0 &&
                sl.getType().getIntOrFloatBitWidth() <= 64)
              lowSlices.push_back(sl);
          for (mach::SliceOp sl : lowSlices)
            sl->setOperand(0, call.getArgs()[i]);
        }
      }
    });

    NeededValues needed(fn, liveAtReturn, liveAtCall, n);
    fn.walk([&](Operation *op) {
      if (auto ret = dyn_cast<func::ReturnOp>(op)) {
        undefize(ret, 0, liveAtReturn);
      } else if (auto call = dyn_cast<mach::CallOp>(op)) {
        llvm::BitVector live = withReads(call, liveAtCall);
        for (unsigned i = 0; i < n; ++i)
          if (needed.contains(call.getResult(i))) {
            live.set(i);
            forCarried(call, i, [&](unsigned from) { live.set(from); });
          }
        // What it does with a register it changes is not known.
        if (auto changes =
                call->getAttrOfType<DenseI32ArrayAttr>("kraftwerk.changes"))
          for (int32_t i : changes.asArrayRef())
            live.set(unsigned(i));
        undefize(call, call.getArgs().getBeginOperandIndex(), live);
      } else if (auto jmp = dyn_cast<mach::JumpIndirectOp>(op)) {
        Value t = jmp.getTarget();
        auto ld = t.getDefiningOp<mach::LoadOp>();
        bool tailCall = matchPattern(t, m_Constant()) ||
                        (ld && matchPattern(ld.getAddr(), m_Constant()));
        if (tailCall)
          undefize(jmp, jmp.getState().getBeginOperandIndex(),
                   withReads(jmp, liveAtCall));
      }
    });
  }
};

} // namespace

std::unique_ptr<Pass> kraftwerk::x86::createPruneStatePass(Convention c) {
  return std::make_unique<PruneStatePass>(c);
}

std::unique_ptr<Pass> kraftwerk::x86::createTailCallsPass() {
  return std::make_unique<TailCallsPass>();
}

void kraftwerk::x86::registerPruneStatePass() {
  PassRegistration<PruneStatePass>();
  PassRegistration<TailCallsPass>();
}
