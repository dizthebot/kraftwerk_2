//===- SavedChanges.cpp - Calls that do not keep callee-saved registers ---===//
//
// A calling convention says a callee returns with the callee-saved registers
// as they were. Compilers keep to it; obfuscators need not: one moves
// instructions of a function (`mov rbx, rcx`) into helpers it calls. Each
// function a call goes to is lifted once (per image and convention) and its
// returns are compared with its entry; a register some return changes is
// listed on the call (`kraftwerk.changes`), and x86-prune-state does not
// carry it across. The callee's own calls are taken to keep the convention.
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
#include "mlir/Dialect/Func/IR/FuncOps.h"
#include "mlir/IR/Diagnostics.h"
#include "mlir/IR/Matchers.h"
#include "mlir/Pass/PassManager.h"
#include "mlir/Transforms/Passes.h"

using namespace mlir;
using namespace kraftwerk;
using namespace kraftwerk::x86;

namespace {

std::vector<unsigned> changesOf(uint64_t entry, const BinaryImage &image,
                                Convention conv, MLIRContext *ctx,
                                unsigned depth);

/// The callee-saved registers `entry` returns changed from (sorted).
std::vector<unsigned> analyze(uint64_t entry, const BinaryImage &image,
                              Convention conv, MLIRContext *ctx,
                              unsigned depth) {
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
  // Its own calls leave rsp where it was, and keep to the convention as far
  // as the same analysis of them says.
  fn->walk([&](mach::CallOp call) {
    if (call.getArgs().size() != arch->numValues ||
        call.getNumResults() != arch->numValues)
      return;
    std::vector<unsigned> inner;
    APInt k;
    if (!call->hasAttr("kraftwerk.import") &&
        matchPattern(call.getTarget(), m_ConstantInt(&k)) &&
        k.getBitWidth() <= 64)
      inner = changesOf(k.getZExtValue(), image, conv, ctx, depth + 1);
    for (unsigned i = 0; i < arch->numValues; ++i)
      if (i == arch->spIdx || (ci.calleeSaved.test(i) && i != arch->memIdx &&
                               !llvm::is_contained(inner, i)))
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
  std::vector<unsigned> changed;
  for (unsigned i = 0; i < arch->numValues; ++i) {
    if (!ci.calleeSavedGPR(i))
      continue;
    bool differs = false;
    fn->walk([&](func::ReturnOp ret) {
      differs |= ret.getNumOperands() == arch->numValues &&
                 ret.getOperand(i) != start.getArgument(i);
    });
    if (differs)
      changed.push_back(i);
  }
  return changed;
}

thread_local bool analyzing = false; // no marks inside the analysis itself

/// What the cache says about `entry`, analyzing it first if needed. A
/// function being analyzed counts as keeping everything (recursion).
std::vector<unsigned> changesOf(uint64_t entry, const BinaryImage &image,
                                Convention conv, MLIRContext *ctx,
                                unsigned depth) {
  constexpr unsigned kMaxDepth = 4;
  if (depth > kMaxDepth || !image.isExecutable(entry) ||
      image.importAt(entry) || image.importThunks().count(entry))
    return {};
  auto &facts = image.calleeFacts();
  const auto key = std::make_pair(entry, int(conv));
  {
    std::lock_guard<std::mutex> g(facts.mu);
    if (auto it = facts.savedChanged.find(key); it != facts.savedChanged.end())
      return it->second;
    if (depth > 0)
      facts.savedChanged[key] = {}; // until known
  }
  const bool was = analyzing;
  analyzing = true;
  std::vector<unsigned> changed = analyze(entry, image, conv, ctx, depth);
  analyzing = was;
  std::lock_guard<std::mutex> g(facts.mu);
  facts.savedChanged[key] = changed;
  return changed;
}

} // namespace

void kraftwerk::x86::markSavedChanges(Operation *root, const BinaryImage &image,
                                      Convention conv) {
  // x86 only: the analysis lifts with the x86 front end.
  auto archOfConv = common::conventionArch(conv);
  if (conv == Convention::None || analyzing || !archOfConv ||
      (*archOfConv != common::Arch::X86_64 && *archOfConv != common::Arch::X86_32))
    return;
  root->walk([&](mach::CallOp call) {
    APInt k;
    const common::ArchInfo *arch =
        common::archOf(call->getParentOfType<func::FuncOp>());
    if (!arch || call->hasAttr("kraftwerk.import") ||
        call->hasAttr("kraftwerk.changes") ||
        !matchPattern(call.getTarget(), m_ConstantInt(&k)) ||
        k.getBitWidth() > 64)
      return;
    std::vector<unsigned> changed =
        changesOf(k.getZExtValue(), image, conv, call.getContext(), 0);
    if (changed.empty())
      return;
    SmallVector<int32_t> regs(changed.begin(), changed.end());
    call->setAttr("kraftwerk.changes",
                  DenseI32ArrayAttr::get(call.getContext(), regs));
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

std::vector<unsigned> kraftwerk::x86::savedChangesOf(const BinaryImage &image,
                                                     uint64_t entry,
                                                     Convention conv) {
  auto &facts = image.calleeFacts();
  std::lock_guard<std::mutex> g(facts.mu);
  auto it = facts.savedChanged.find({entry, int(conv)});
  return it == facts.savedChanged.end() ? std::vector<unsigned>() : it->second;
}
