//===- SavedChanges.cpp - Callees that break the calling convention -------===//
//
// A calling convention says a callee returns with the callee-saved registers
// as they were. Compilers keep to it; obfuscators need not: one moves
// instructions of a function (`mov rbx, rcx`) into helpers it calls. Each
// function a call goes to is lifted once (per image and convention) and its
// returns are compared with its entry; a register some return changes is
// listed on the call (`kraftwerk.changes`), and x86-prune-state does not
// carry it across.
//
// Such a helper also reads registers that pass no arguments (`mov [rdi], r10b`
// with a loop counter of its caller in r10). What it uses for stores, calls,
// branches or a callee-saved register it changes is listed too
// (`kraftwerk.reads`), and what its other results come from as pairs of
// registers (`kraftwerk.carries`: after it, at its entry), which counts if the
// caller uses the result. x86-prune-state passes these on.
//
// A callee that does not lift, or never returns, is trusted. x86 only.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Dialect/Mach/MachOps.h"
#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Target/Common/ArchState.h"
#include "kraftwerk/Target/Common/Convention.h"
#include "kraftwerk/Target/X86/Lifter.h"
#include "kraftwerk/Target/X86/Passes.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlowOps.h"
#include "mlir/Dialect/Func/IR/FuncOps.h"
#include "mlir/Dialect/Math/IR/Math.h"
#include "mlir/IR/Diagnostics.h"
#include "mlir/IR/Matchers.h"
#include "mlir/Pass/PassManager.h"
#include "mlir/Interfaces/ControlFlowInterfaces.h"
#include "mlir/Interfaces/SideEffectInterfaces.h"
#include "mlir/Transforms/Passes.h"
#include "llvm/ADT/BitVector.h"
#include "llvm/ADT/DenseSet.h"

using namespace mlir;
using namespace kraftwerk;
using namespace kraftwerk::x86;

namespace {

using Breaks = BinaryImage::CalleeFacts::Breaks;

Breaks breaksOf(uint64_t entry, const BinaryImage &image, Convention conv,
                MLIRContext *ctx, unsigned levels);

/// The constant a call or jump goes to, unless it is an import.
std::optional<uint64_t> localTarget(Operation *op, Value target) {
  APInt k;
  if (op->hasAttr("kraftwerk.import") ||
      !matchPattern(target, m_ConstantInt(&k)) || k.getBitWidth() > 64)
    return std::nullopt;
  return k.getZExtValue();
}

/// The state values at the entry of a function that values in it come from.
class EntryUses {
public:
  EntryUses(func::FuncOp fn, unsigned numValues,
            llvm::function_ref<Breaks(Operation *, Value)> calleeOf)
      : start(&fn.getBody().front()), numValues(numValues),
        calleeOf(calleeOf) {}

  void need(Value v) {
    if (v && seen.insert(v).second)
      work.push_back(v);
  }
  llvm::BitVector take() {
    llvm::BitVector out(numValues);
    while (!work.empty()) {
      Value v = work.pop_back_val();
      if (auto arg = dyn_cast<BlockArgument>(v)) {
        Block *b = arg.getOwner();
        if (b == start && arg.getArgNumber() < numValues)
          out.set(arg.getArgNumber());
        for (auto it = b->pred_begin(); it != b->pred_end(); ++it)
          if (auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator()))
            need(br.getSuccessorOperands(it.getSuccessorIndex())
                     [arg.getArgNumber()]);
        continue;
      }
      Operation *op = v.getDefiningOp();
      if (auto call = dyn_cast<mach::CallOp>(op)) {
        const unsigned i = cast<OpResult>(v).getResultNumber();
        for (auto [after, before] : calleeOf(call, call.getTarget()).carries)
          if (after == i && before < call.getArgs().size())
            need(call.getArgs()[before]);
        continue;
      }
      for (Value o : op->getOperands())
        need(o);
    }
    return out;
  }

private:
  Block *start;
  unsigned numValues;
  llvm::function_ref<Breaks(Operation *, Value)> calleeOf;
  llvm::DenseSet<Value> seen;
  SmallVector<Value> work;
};

/// Whether a value is what a register held at the entry of a function: the
/// argument, or loaded from the slot of the frame it was saved to. A call in
/// between could have written there, as far as the promotion of the stack can
/// tell; the function itself must not have.
class Restored {
public:
  Restored(func::FuncOp fn, const common::ArchInfo &arch)
      : start(fn.getBody().front()), arch(arch) {
    fn.walk([&](mach::StoreOp st) {
      if (auto at = slotOf(st.getAddr()))
        stores.push_back({*at, st});
    });
  }

  bool is(Value v, unsigned reg) const {
    llvm::DenseSet<Value> seen;
    SmallVector<Value> work{v};
    while (!work.empty()) {
      Value x = work.pop_back_val();
      if (x == start.getArgument(reg) || !seen.insert(x).second)
        continue;
      if (auto arg = dyn_cast<BlockArgument>(x)) {
        Block *b = arg.getOwner();
        if (b == &start)
          return false; // another register
        for (auto it = b->pred_begin(); it != b->pred_end(); ++it) {
          auto br = dyn_cast<BranchOpInterface>((*it)->getTerminator());
          Value in = br ? br.getSuccessorOperands(it.getSuccessorIndex())
                              [arg.getArgNumber()]
                        : Value();
          if (!in)
            return false;
          work.push_back(in);
        }
        continue;
      }
      auto ld = x.getDefiningOp<mach::LoadOp>();
      auto at = ld ? slotOf(ld.getAddr()) : std::nullopt;
      if (!at || !savedAt(*at, bytesOf(ld.getType()), reg))
        return false;
    }
    return true;
  }

private:
  static int64_t bytesOf(Type t) {
    return t.isIntOrFloat() ? (t.getIntOrFloatBitWidth() + 7) / 8 : 1 << 20;
  }
  /// `addr` from the stack pointer at entry.
  std::optional<int64_t> slotOf(Value addr) const {
    int64_t off = 0;
    APInt k;
    while (Operation *op = addr.getDefiningOp()) {
      const bool add = isa<arith::AddIOp>(op);
      if ((!add && !isa<arith::SubIOp>(op)) ||
          !matchPattern(op->getOperand(1), m_ConstantInt(&k)))
        return std::nullopt;
      off += add ? k.getSExtValue() : -k.getSExtValue();
      addr = op->getOperand(0);
    }
    if (addr != start.getArgument(arch.spIdx))
      return std::nullopt;
    return off;
  }
  /// Whether the function stores `reg` there, and nothing else.
  bool savedAt(int64_t at, int64_t bytes, unsigned reg) const {
    bool saved = false;
    for (auto [to, st] : stores) {
      const int64_t n = bytesOf(st.getValue().getType());
      if (to + n <= at || at + bytes <= to)
        continue;
      if (to != at || n != bytes || st.getValue() != start.getArgument(reg))
        return false;
      saved = true;
    }
    return saved;
  }

  Block &start;
  const common::ArchInfo &arch;
  SmallVector<std::pair<int64_t, mach::StoreOp>> stores;
};

/// What `entry` does that its convention does not allow. `callees`: what it
/// took the functions it calls to do.
Breaks analyze(uint64_t entry, const BinaryImage &image, Convention conv,
               MLIRContext *ctx, unsigned levels,
               std::map<uint64_t, Breaks> &callees) {
  ScopedDiagnosticHandler silence(ctx, [](Diagnostic &) { return success(); });
  OwningOpRef<ModuleOp> mod = ModuleOp::create(UnknownLoc::get(ctx));
  LiftOptions lopts;
  lopts.maxInstructions = 2000;
  lopts.stubUntranslatable = true;
  auto fn = liftFunction(*mod, image, entry, "callee", lopts);
  if (failed(fn))
    return {};
  const common::ArchInfo *arch = common::archOf(*fn);
  if (!arch)
    return {};
  common::ConventionInfo ci = common::conventionInfo(conv, arch->arch);
  auto calleeOf = [&](Operation *op, Value target) {
    auto to = localTarget(op, target);
    if (!to)
      return Breaks();
    auto it = callees.find(*to);
    if (it == callees.end())
      it = callees.emplace(*to, breaksOf(*to, image, conv, ctx, levels - 1)).first;
    return it->second;
  };
  // Its own calls take the return address off the stack, and keep to the
  // convention as far as the same analysis of them says.
  fn->walk([&](mach::CallOp call) {
    if (call.getArgs().size() != arch->numValues ||
        call.getNumResults() != arch->numValues)
      return;
    std::vector<unsigned> inner = calleeOf(call, call.getTarget()).changed;
    OpBuilder b(call->getBlock(), std::next(call->getIterator()));
    Value sp = call.getArgs()[arch->spIdx];
    Value popped = arith::AddIOp::create(
        b, call.getLoc(), sp,
        arith::ConstantOp::create(
            b, call.getLoc(),
            b.getIntegerAttr(sp.getType(), arch->callPushBytes)));
    call.getResult(arch->spIdx).replaceAllUsesWith(popped);
    for (unsigned i = 0; i < arch->numValues; ++i)
      if (i != arch->spIdx && ci.calleeSaved.test(i) && i != arch->memIdx &&
          !llvm::is_contained(inner, i))
        call.getResult(i).replaceAllUsesWith(call.getArgs()[i]);
  });
  PassManager pm(ctx);
  pm.enableVerifier(false);
  pm.addPass(createCanonicalizerPass());
  pm.addPass(createCSEPass());
  PromoteStackOptions po;
  po.convention = conv;
  addPromoteStackPipeline(pm, po);
  if (failed(pm.run(*mod)))
    return {};
  Block &start = fn->getBody().front();
  Breaks out;
  Restored restored(*fn, *arch);
  for (unsigned i = 0; i < arch->numValues; ++i) {
    if (!ci.calleeSavedGPR(i))
      continue;
    bool differs = false;
    fn->walk([&](func::ReturnOp ret) {
      differs |= ret.getNumOperands() == arch->numValues &&
                 !restored.is(ret.getOperand(i), i);
    });
    if (differs)
      out.changed.push_back(i);
  }

  // What it reads. Registers it only saves and restores are gone by now, with
  // the stores to its own frame.
  const unsigned n = arch->numValues;
  llvm::BitVector passed = ci.arguments;
  passed |= ci.calleeSaved;
  passed |= ci.calleeSavedLow64;
  passed.set(arch->memIdx);
  EntryUses uses(*fn, n, calleeOf);
  auto needPassed = [&](Operation *op, Value target, OperandRange state) {
    uses.need(target);
    if (state.size() != n)
      return;
    Breaks inner = calleeOf(op, target);
    for (unsigned i = 0; i < n; ++i)
      if (passed.test(i) || llvm::is_contained(inner.reads, i))
        uses.need(state[i]);
  };
  fn->walk([&](Operation *op) {
    if (op == fn->getOperation())
      return;
    if (auto ret = dyn_cast<func::ReturnOp>(op)) {
      if (ret.getNumOperands() == n) {
        uses.need(ret.getOperand(arch->memIdx));
        for (unsigned i : out.changed)
          uses.need(ret.getOperand(i));
      }
    } else if (auto call = dyn_cast<mach::CallOp>(op)) {
      needPassed(op, call.getTarget(), call.getArgs());
    } else if (auto jump = dyn_cast<mach::JumpIndirectOp>(op)) {
      needPassed(op, jump.getTarget(), jump.getState());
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
          uses.need(op->getOperand(i));
    } else if (!isMemoryEffectFree(op)) {
      for (Value v : op->getOperands())
        uses.need(v);
    }
  });
  llvm::BitVector reads = uses.take();
  reads.reset(passed);
  for (unsigned i : reads.set_bits())
    out.reads.push_back(i);

  for (unsigned i = 0; i < n; ++i) {
    if (passed.test(i) && !ci.arguments.test(i))
      continue;
    EntryUses from(*fn, n, calleeOf);
    bool kept = true; // on all returns
    fn->walk([&](func::ReturnOp ret) {
      if (ret.getNumOperands() != n)
        return;
      kept &= ret.getOperand(i) == start.getArgument(i);
      from.need(ret.getOperand(i));
    });
    llvm::BitVector entry = from.take();
    entry.reset(passed);
    // `sete al` keeps the rest of rax, which nobody means.
    if (ci.returned.test(i) && !kept)
      entry.reset(i);
    for (unsigned j : entry.set_bits())
      out.carries.push_back({i, j});
  }
  return out;
}

thread_local bool analyzing = false; // no marks inside the analysis itself

/// What `entry` does against its convention, following `levels` levels of
/// calls (a function calling itself is followed that far, too). It depends on
/// nothing else: not on the lifts before, nor on other threads.
Breaks breaksOf(uint64_t entry, const BinaryImage &image, Convention conv,
                MLIRContext *ctx, unsigned levels) {
  if (!levels || !image.isExecutable(entry) || image.importAt(entry) ||
      image.importThunks().count(entry))
    return {};
  auto &facts = image.calleeFacts();
  const auto key = std::make_tuple(entry, int(conv), levels);
  std::vector<BinaryImage::CalleeFacts::Analysis> known;
  {
    std::lock_guard<std::mutex> g(facts.mu);
    if (auto it = facts.breaks.find(key); it != facts.breaks.end())
      return it->second;
    if (auto it = facts.analyses.find({entry, int(conv)}); it != facts.analyses.end())
      known = it->second;
  }
  // Analyzed with another number of levels: the same if its callees are.
  for (const auto &a : known)
    if (llvm::all_of(a.callees, [&](const auto &c) {
          return breaksOf(c.first, image, conv, ctx, levels - 1) == c.second;
        })) {
      std::lock_guard<std::mutex> g(facts.mu);
      return facts.breaks[key] = a.result;
    }
  BinaryImage::CalleeFacts::Analysis a;
  const bool was = analyzing;
  analyzing = true;
  a.result = analyze(entry, image, conv, ctx, levels, a.callees);
  analyzing = was;
  std::lock_guard<std::mutex> g(facts.mu);
  facts.breaks[key] = a.result;
  Breaks result = a.result;
  facts.analyses[{entry, int(conv)}].push_back(std::move(a));
  return result;
}

constexpr unsigned kLevels = 5;

/// The analysis lifts with the x86 front end.
bool analyzes(Convention conv) {
  auto arch = common::conventionArch(conv);
  return conv != Convention::None && arch &&
         (*arch == common::Arch::X86_64 || *arch == common::Arch::X86_32);
}

} // namespace

void kraftwerk::x86::markSavedChanges(Operation *root, const BinaryImage &image,
                                      Convention conv) {
  if (analyzing || !analyzes(conv))
    return;
  root->walk([&](Operation *op) {
    auto call = dyn_cast<mach::CallOp>(op);
    auto jump = dyn_cast<mach::JumpIndirectOp>(op); // a tail call
    if ((!call && !jump) || op->hasAttr("kraftwerk.changes") ||
        op->hasAttr("kraftwerk.reads") || op->hasAttr("kraftwerk.carries") ||
        !common::archOf(op->getParentOfType<func::FuncOp>()))
      return;
    auto to = localTarget(op, call ? call.getTarget() : jump.getTarget());
    if (!to)
      return;
    const Breaks breaks = breaksOf(*to, image, conv, op->getContext(), kLevels);
    auto mark = [&](StringRef name, const SmallVector<int32_t> &regs) {
      if (!regs.empty())
        op->setAttr(name, DenseI32ArrayAttr::get(op->getContext(), regs));
    };
    mark("kraftwerk.reads", {breaks.reads.begin(), breaks.reads.end()});
    if (!call)
      return;
    mark("kraftwerk.changes", {breaks.changed.begin(), breaks.changed.end()});
    SmallVector<int32_t> carries;
    for (auto [after, before] : breaks.carries)
      if (after != before) // PruneState takes that for granted
        carries.append({int32_t(after), int32_t(before)});
    mark("kraftwerk.carries", carries);
  });
}

namespace {
struct MarkSavedChangesPass
    : PassWrapper<MarkSavedChangesPass, OperationPass<func::FuncOp>> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(MarkSavedChangesPass)
  MarkSavedChangesPass(const BinaryImage &image, Convention conv)
      : image(image), conv(conv) {}
  StringRef getArgument() const override { return "kraftwerk-mark-saved-changes"; }
  void runOnOperation() override { markSavedChanges(getOperation(), image, conv); }
  const BinaryImage &image;
  Convention conv;
};
} // namespace

std::unique_ptr<Pass>
kraftwerk::x86::createMarkSavedChangesPass(const BinaryImage &image,
                                           Convention conv) {
  return std::make_unique<MarkSavedChangesPass>(image, conv);
}

Breaks kraftwerk::x86::conventionBreaksOf(const BinaryImage &image,
                                          uint64_t entry, Convention conv) {
  auto &facts = image.calleeFacts();
  {
    std::lock_guard<std::mutex> g(facts.mu);
    if (auto it = facts.breaks.find({entry, int(conv), kLevels}); it != facts.breaks.end())
      return it->second;
  }
  if (!analyzes(conv))
    return {};
  MLIRContext ctx(MLIRContext::Threading::DISABLED);
  ctx.loadDialect<mach::MachDialect, arith::ArithDialect, math::MathDialect,
                  cf::ControlFlowDialect, func::FuncDialect>();
  return breaksOf(entry, image, conv, &ctx, kLevels);
}
