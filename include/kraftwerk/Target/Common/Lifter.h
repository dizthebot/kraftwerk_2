//===- Lifter.h - Architecture-neutral function lifter ---------*- C++ -*-===//
//
// The lifter driver shared by the front ends: discovery by recursive descent
// over direct branches, one MLIR block per leader taking the full machine
// state (ArchState.h) as arguments, the resolver's hooks (known indirect
// targets, decided branches, stubs). A front end decodes instructions and
// lifts one instruction at a time into the state.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_TARGET_COMMON_LIFTER_H
#define KRAFTWERK_TARGET_COMMON_LIFTER_H

#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Target/Common/ArchState.h"

#include "mlir/Dialect/Func/IR/FuncOps.h"
#include "mlir/IR/Builders.h"
#include "mlir/IR/BuiltinOps.h"

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace kraftwerk::common {

struct LiftOptions {
  /// Upper bound on decoded instructions per function.
  unsigned maxInstructions = 100000;
  /// If set, only about so many blocks are lifted, those nearest to the entry
  /// first; code beyond continues through a mach.jump_indirect to its address
  /// that is marked `kraftwerk.cut`.
  /// For callers that lift code as they reach it (the devirtualizer): junk
  /// branches can lead to thousands of blocks that never run. If all paths
  /// join again a little later, they are lifted up to there, so that no
  /// branch is cut off from its join point. Calls are taken to return,
  /// instead of looking through the callee.
  unsigned maxBlocks = 0;
  /// Region lift: if non-zero, only instructions in [entry, regionEnd) are
  /// decoded. Any control-flow target at or past regionEnd (or below entry)
  /// becomes a stub that continues through a mach.jump_indirect to its
  /// address (like a cut block), so a chosen slice of a huge function can be
  /// read on its own. The slice is not a real function; callers that want a
  /// meaningful signature should not combine this with returnRax.
  uint64_t regionEnd = 0;
  /// Also emit `<name>.state(ptr)`, which loads the machine state from the
  /// architecture's C state struct, calls the lifted function and stores it
  /// back (x86: kraftwerk_x86_state).
  bool emitStateWrapper = false;
  /// State values that are constants at function entry (state index ->
  /// value): the entry block passes them instead of the function's
  /// arguments. RISC-V uses it for gp, which relaxed code reads as a base
  /// and which no function changes (BinaryImage::riscvGlobalPointer).
  std::map<unsigned, uint64_t> entryConstants;
  /// If set, instructions without semantics (or that fail to lift) are
  /// reported here and skipped instead of failing the lift. The resulting
  /// function is not meaningful; this is for coverage surveys.
  std::function<void(uint64_t addr, llvm::StringRef mnemonic,
                     llvm::StringRef text, llvm::StringRef reason)>
      onUnsupported;

  //===--- Control-flow resolution (see Resolve.h) ----------------------===//
  /// Known targets of indirect jumps (jump instruction address -> targets).
  /// The jump becomes a cf.switch over them whose default edge stays a
  /// mach.jump_indirect, so an incomplete set is never wrong.
  std::map<uint64_t, std::vector<uint64_t>> indirectTargets;
  /// Jumps whose target set is proven complete (every value the target can
  /// have, see ValueSets in Resolve.cpp): their switch has no
  /// mach.jump_indirect default.
  std::set<uint64_t> indirectComplete;
  /// Conditional branches whose condition was proven constant (instruction
  /// address -> taken target). The other side is not decoded; it becomes a
  /// stub block continuing at its address through mach.jump_indirect, so
  /// the lift stays exact even if the proof were wrong.
  std::map<uint64_t, uint64_t> branchTaken;
  /// Decisions in branchTaken whose condition was proven constant for all
  /// inputs (opaque predicates): the branch becomes an unconditional branch
  /// to the taken side instead of keeping the stub for the other side.
  std::set<uint64_t> branchProven;
  /// Lift proven branches like folded ones (a cond_br and a stub for the
  /// other side), so the resolver can check the proofs again on later,
  /// more complete lifts; the final lift drops the other side.
  bool keepProvenStubs = false;
  /// Lift what cannot be translated as exact stand-ins instead of failing:
  /// undecodable bytes trap, and code that is unmapped or has no semantics
  /// becomes mach.jump_indirect to its address.
  bool stubUntranslatable = false;
  /// Returns whose popped address is not the caller's (protected code
  /// chains its blocks with `push X; ret` and `xchg [rsp], reg; ret`): a
  /// return with known targets (indirectTargets, keyed on the ret's
  /// address) jumps there; any other value returns. With retProbes (the
  /// resolver's iterations) a return without known targets is lifted as a
  /// mach.jump_indirect marked `kraftwerk.ret`, so the resolver computes
  /// its target set like any other jump's; the caller's return address
  /// never has a constant set, so real returns stay returns.
  bool retProbes = false;
  /// x86: the direction flag, for code evaluated piece by piece. Normally it
  /// is taken to be clear, and `std` has no semantics. If this is set, the
  /// code is lifted for that value (true: string instructions count down), and
  /// an instruction that changes it ends the piece: a mach.jump_indirect to
  /// the next instruction, its new value in the attribute `kraftwerk.down`.
  std::optional<bool> stringsDown;
  /// Returns shown not to pop the caller's return address (the resolver:
  /// the popped slot is not the untouched one at the entry stack pointer)
  /// whose targets are not all known: they stay unresolved
  /// mach.jump_indirect instead of becoming returns.
  std::set<uint64_t> retJumps;
  /// Indirect jumps (and returns used as jumps) that are calls with a pushed
  /// return address, `push next; push target; ret` or `push next; jmp reg`:
  /// jump address -> the `next`s (several if call sites share the jump).
  /// Lifted as a mach.call of the target that continues at `next`, under a
  /// check that the slot at the stack pointer holds `next` (it folds when
  /// the push is in sight; otherwise the jump stays a mach.jump_indirect on
  /// the other side).
  std::map<uint64_t, std::vector<uint64_t>> callJumps;
  /// Those whose slot was proven to hold the pushed address: no check.
  std::set<uint64_t> callJumpsProven;

  /// An edge of the function: the address of the instruction that ends the
  /// source block, and the successor (0: taken or only, 1: not taken).
  using Edge = std::pair<uint64_t, unsigned>;
  /// Edges that get their own copy of the blocks they lead through (a list
  /// of block addresses; the first is the edge's destination). Where the
  /// last copy leaves the path it joins the original code. Copies are exact
  /// whatever the path is; the resolver picks paths whose branches are
  /// constant when entered over the edge: the compare chain of a
  /// control-flow flattening dispatcher behind `state = constant`.
  std::map<Edge, std::vector<uint64_t>> edgePaths;
  /// What an indirect jump (its address) does in the copy for an edge, in
  /// place of `indirectTargets` and `callJumps`: a `ret` shared by a jump
  /// and a call does one thing in each copy. Without an entry a copy does
  /// what is known for the address.
  struct CopyJump {
    std::vector<uint64_t> targets, callReturns;
  };
  std::map<std::pair<uint64_t, Edge>, CopyJump> copyJumps;
  /// Instructions that select between two values (`cmovcc`, `csel`) lifted
  /// as a branch with an edge per value (edges {address, 0} and {address,
  /// 1}), so each can have a path of its own: `state = cond ? a : b`.
  std::set<uint64_t> splitSelects;

  /// Optional outputs for the resolver.
  struct Info {
    std::map<mlir::Block *, Edge> copies; // blocks of edgePaths
    std::map<mlir::Block *, uint64_t> blockAddrs; // first instruction
    std::set<uint64_t> condBranches;              // conditional branches
    std::set<uint64_t> indirectJumps;             // indirect jumps
    std::set<uint64_t> stubs;                     // addresses of stub blocks
    std::map<uint64_t, uint64_t> untaken; // decided branch -> untaken address
  };
  Info *info = nullptr;
};

/// How an instruction ends its basic block.
struct Terminator {
  enum Kind { None, Jump, Branch, Return, Trap } kind = None;
  mlir::Value target; // Jump / Branch
  mlir::Value cond;   // Branch
};

/// What the driver needs to know about one decoded instruction.
struct InsnInfo {
  enum class Flow {
    Normal,       // falls through (calls included)
    Jump,         // unconditional branch, direct or not
    CondJump,     // conditional branch (falls through when not taken)
    Return,
    Trap,         // ends execution (ud2, hlt, brk, fast fail)
  };
  uint64_t addr = 0;
  unsigned length = 0;
  Flow flow = Flow::Normal;
  /// Direct target of a Jump/CondJump, or of a direct call.
  std::optional<uint64_t> target;
  bool isCall = false;
  /// The slot a call loads its target from (x86 `call [slot]`, AArch64
  /// `adrp; ldr; blr`).
  std::optional<uint64_t> callSlot;
  /// The instruction is a block of its own (x86 rep loops branch back to
  /// themselves).
  bool ownBlock = false;
  std::string mnemonic, text;

  uint64_t next() const { return addr + length; }
  bool isTerminator() const { return flow != Flow::Normal; }
  bool isIndirectJump() const { return flow == Flow::Jump && !target; }
  std::optional<uint64_t> directTarget() const {
    return flow == Flow::Jump || flow == Flow::CondJump ? target
                                                       : std::nullopt;
  }
  std::optional<uint64_t> callTarget() const {
    return isCall ? target : std::nullopt;
  }
};

/// What a front end may use while lifting an instruction.
class LiftContext {
public:
  virtual ~LiftContext() = default;
  virtual mlir::OpBuilder &builder() = 0;
  /// The block of a leader, or null.
  virtual mlir::Block *blockFor(uint64_t addr) = 0;
  virtual mlir::Location locFor(uint64_t addr) = 0;
};

/// One architecture's decoder and instruction semantics.
class FrontEnd {
public:
  virtual ~FrontEnd() = default;
  virtual const ArchInfo &arch() const = 0;

  enum class Decoded { Ok, Unmapped, Undecodable };
  /// Decodes the instruction at `addr` into `info`. With `keep`, the front
  /// end keeps what it needs to lift the instruction later.
  virtual Decoded decode(uint64_t addr, InsnInfo &info, bool keep) = 0;

  enum class Status {
    Ok,          // lifted; `state` and `term` updated
    Done,        // lifted, and the front end terminated the block itself
    NoSemantics, // nothing was changed
    Failed,      // could not be lifted (reason in `err`); state unchanged
    Error,       // hard error (`err`), even in survey mode
  };
  /// Lifts the kept instruction `insn` at the builder's insertion point.
  /// `state` is the flattened machine state, read and updated in place.
  virtual Status lift(LiftContext &ctx, const InsnInfo &insn,
                      llvm::SmallVectorImpl<mlir::Value> &state,
                      Terminator &term, std::string &err) = 0;

  /// Emits the `<name>.state` wrapper (LiftOptions::emitStateWrapper).
  virtual void emitStateWrapper(mlir::ModuleOp module, mlir::func::FuncOp fn) {}
};

/// Lifts the function at `entry` into `module` as `func.func @name`. The
/// signature is (state) -> (state) of the front end's architecture; non-x86
/// functions carry `kraftwerk.arch`. Emits a diagnostic and fails on
/// undecodable or unsupported instructions.
mlir::FailureOr<mlir::func::FuncOp>
liftFunction(FrontEnd &fe, mlir::ModuleOp module, const BinaryImage &image,
             uint64_t entry, llvm::StringRef name,
             const LiftOptions &options = {});

/// Library functions that never return, by name ("abort", "libc.so!exit"): a
/// call to an import thunk for one ends its block (on ARM, literal pools
/// follow such calls).
/// Decorated names (`dll!name`, `name@version`) as well.
bool isNoReturnImport(llvm::StringRef name);

} // namespace kraftwerk::common

#endif
