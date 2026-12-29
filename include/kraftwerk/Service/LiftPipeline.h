//===- LiftPipeline.h - Lift a function into all output views --*- C++ -*-===//
//
// Lifts one function with the options the UI and the agent offer and
// renders it as mach MLIR, LLVM IR, LLVM IR after -O2 and x86-64 assembly.
// Every view comes with the instruction address of each line (0 when the
// line has none), from the ops' NameLocs: in LLVM IR they travel as debug
// line numbers (address - image base + 1) and are removed from the text.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_LIFTPIPELINE_H
#define KRAFTWERK_SERVICE_LIFTPIPELINE_H

#include "kraftwerk/Service/CallSummary.h"
#include "kraftwerk/Service/PseudoC.h"
#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Support/Lean.h"
#include "kraftwerk/Target/X86/Resolve.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace mlir {
class Operation;
}

namespace kraftwerk::service {

struct LiftRequest {
  uint64_t addr = 0;
  std::string name;          // function name in the output (default sub_ADDR)
  std::string abi;           // "", "sysv", "win64"
  bool optimize = true;      // canonicalize, CSE, image constants, vectorize
  bool resolve = false;
  /// Devirtualize: evaluate the function through the interpreter it runs
  /// over constant bytecode (vm dialect, lib/VM/Devirtualize.cpp).
  bool devirtualize = false;
  /// Per-lift override for BinaryImage::isSnapshot() (nullopt = inherit).
  std::optional<bool> snapshot;
  unsigned resolveIterations = 256;
  bool mba = false;
  /// Run loops whose state is known at lift time and keep only their
  /// result (anti-tamper checksums, decryption over constant data; see
  /// LoopEvaluation.h). Off: such checks stay visible as loops.
  bool evalLoops = true;
  /// C view: cut the unused part off the function's own stack and name its
  /// slots (StackFrame.h). Off: the 64 KB frame with raw offsets, whose
  /// numbers no reader of the IR text takes for constants of the code (CVE
  /// matching).
  bool readableFrame = true;
  bool vectorize = true;
  /// C signature: the LLVM views get `i64|void NAME(args...)`, a wrapper
  /// taking the convention's argument registers (plus any other input the
  /// code really reads) and returning rax if some return path sets it.
  /// Needs `abi`.
  bool returnRax = false;
  /// Region lift: if non-zero, lift only the slice [addr, regionEnd) of the
  /// function, stubbing out-of-range targets (see LiftOptions::regionEnd).
  /// For reading part of a very large function; not a real function, so it is
  /// forced to the state ABI (no returnRax C signature).
  uint64_t regionEnd = 0;
  /// Pseudo C (view c): drop the block of SSA-temporary declarations (a huge
  /// function has thousands), replacing it with a count. The output no longer
  /// compiles but is far smaller and starts at the logic.
  bool elideTempDecls = false;
  /// With returnRax: summaries of callees (lifted or imports) that give
  /// calls their real argument count; unknown callees keep all argument
  /// registers.
  SummaryLookup callees;
  /// Makes `callees` know the functions given (a virtual call's targets,
  /// found only while lifting). Empty: what it knows is all there is.
  std::function<void(const std::vector<uint64_t> &)> summarize;
  /// Names for call targets in the C view (user names); empty: symbols.
  std::function<std::string(uint64_t)> nameOf;
  /// C++ (RTTI): in the method at `method`, the function a virtual call on
  /// `this` through vtable offset `offset` reaches, with a label
  /// ("Foo[3]"); nullopt when unknown or ambiguous.
  std::function<std::optional<std::pair<uint64_t, std::string>>(uint64_t method, int64_t offset)>
      virtualTarget;
  /// C++ (RTTI): the class of `this` in the method at `method` that stores
  /// the vftables `stored` into its object (constructors, destructors):
  /// {class name, whether objects start with a vftable}.
  std::function<std::optional<std::pair<std::string, bool>>(uint64_t method,
                                                            const std::vector<uint64_t> &stored)>
      thisClass;
  /// Debug info: the variables a register holds from `addr` on (location
  /// ranges that start there). A pseudo C temporary set by the instruction
  /// just before gets the name.
  std::function<std::vector<std::string>(uint64_t addr)> registerVarsFrom;
  /// Called with the module holding the final, simplified mach function
  /// (what the mach view prints), before export: for analyses that need
  /// the IR itself (CVE guards). The module dies after runLift.
  std::function<void(mlir::Operation *module)> inspectMach;
  /// Lean verification: every deobfuscation step of this lift (opaque
  /// predicates, constant values, stack offsets, path conditions, MBA
  /// rewrites) as a Lean 4 theorem checked with bv_decide after the lift
  /// (Support/Lean.h). Needs Lean 4 (elan); slow on big functions.
  bool lean = false;
  std::string leanBin;          ///< empty: lean::findLean
  unsigned leanSatTimeout = 120; ///< seconds per theorem
  /// Resolution never follows jumps to these (x86::ResolveOptions).
  std::shared_ptr<const std::set<uint64_t>> stopTargets;
  bool wantLLVM = true, wantLLVMOpt = true, wantAsm = true;
  /// Interleave the source instruction (disassembly) as a comment above each
  /// IR block in the llvm/llvm_o2 views (lift with_asm), and annotate loads/
  /// stores with their struct offset and resolved-global symbol.
  bool withAsm = false;
  unsigned llvmOptLevel = 2;
  const std::atomic<bool> *cancel = nullptr;
};

struct TextView {
  std::string text;
  std::vector<uint64_t> lineAddrs; // per line, 0 = none
};

struct LiftDiagnostic {
  uint64_t addr = 0;
  std::string kind;    // "stub", "unresolved", "error", "note"
  std::string message;
};

/// What MBA simplification did in one lift.
struct MBAStats {
  bool ran = false;          ///< --mba was on and SiMBA is built in
  unsigned candidates = 0;   ///< MLIR slices handed to SiMBA
  unsigned simplified = 0;   ///< MLIR slices replaced
  unsigned rejected = 0;     ///< not smaller, or not proven
  unsigned llvmSimplified = 0; ///< LLVM-level cones fitted and proven
  unsigned llvmOpaque = 0;     ///< LLVM-level conditions proven constant
  unsigned small = 0;          ///< readability: cones over <= 16 input bits (always on)
};

/// Lean verification of one lift (LiftRequest::lean).
struct LeanVerification {
  lean::Recording recording;
  lean::RunResult run;
  std::string title;           ///< of the .lean file
  unsigned satTimeoutSec = 120;
};

struct LiftResult {
  bool ok = false;
  /// Set when LiftRequest::lean was on.
  std::shared_ptr<LeanVerification> lean;
  std::string error;
  TextView mach, llvm, llvmOpt, assembly;
  /// C of the C view (needs `abi`; empty otherwise).
  TextView pseudoC;
  /// Global function-pointer slots populated by GetProcAddress/dlsym in this
  /// lift (propagated to Session names & applied global types).
  std::vector<ResolvedGlobal> resolvedGlobals;
  std::vector<LiftDiagnostic> diagnostics;
  x86::ResolveStats stats;
  MBAStats mba;
  /// The base addresses are relative to (BinaryImage::programBase): printed in the
  /// footer so a one-shot --tool run and a persistent server, which may load
  /// at different bases, are told apart at a glance.
  uint64_t imageBase = 0;
  unsigned instructions = 0;   // lifted instructions (distinct addresses)
  unsigned ops = 0;            // ops in the final mach function
  double seconds = 0;
};

/// Call once per process before running lifts from several threads.
void initializeLiftPipeline();

LiftResult runLift(const BinaryImage &image, const LiftRequest &request);

/// Lifts and simplifies the function at `addr` under `conv` (as runLift
/// does for the mach view) and summarizes it for its callers. Nested calls
/// use `callees`.
CallSummary summarizeFunction(const BinaryImage &image, uint64_t addr,
                              x86::Convention conv, const SummaryLookup &callees,
                              bool resolve = true,
                              const std::atomic<bool> *cancel = nullptr);

/// Optimizes LLVM IR text (from the user or the agent) at `optLevel` and
/// compiles it to x86-64 assembly; returns the assembly or an error message
/// in `error`.
std::string compileLLVM(const std::string &ir, unsigned optLevel,
                        std::string &error, std::string *optimizedIR = nullptr);

} // namespace kraftwerk::service

#endif
