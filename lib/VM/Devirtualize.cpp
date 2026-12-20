//===- Devirtualize.cpp - VM devirtualization by partial evaluation -------===//
//
// A protected function that runs an interpreter over constant bytecode is
// evaluated symbolically from its entry:
//
// - its inputs (argument registers, callee-saved registers, ...) are
//   symbolic: every operation on them is emitted, as itself, into the new
//   body (and folded where an operand is constant);
// - the stack pointer is "entry sp + offset" (Stack), so addresses into the
//   frames of the function and of the interpreter it calls are known
//   exactly; memory there is tracked byte by byte (each byte remembers the
//   emitted value and byte it came from), which is where a VM keeps its
//   context, virtual stack and the arguments it was given;
// - loads from read-only memory at constant addresses are constants: the
//   bytecode, the handler table;
// - direct calls are evaluated inline through their lifted (resolved) IR,
//   and threaded-code indirect jumps (`mach.jump_indirect`) to constant code
//   addresses lift and evaluate handler fragments on demand;
// - branches and switches are decided by constants, or reconvergent diamond
//   branches (junk obfuscation diamonds or straight-line select diamonds)
//   are evaluated on both arms and merged at their common join point;
// - calls (or VM-exit returns) to external imports (IAT/GOT slots or import
//   thunks) are emitted as `mach.call` using the target ABI, with their
//   return values remaining symbolic.
//
// What remains is the computation on the real inputs. Each dispatch through
// a table indexed by a fetched byte becomes a `vm.insn` (vip, opcode,
// handler, dispatcher), bracketed by `vm.enter` / `vm.exit` per interpreter
// run, so the recovered bytecode program is part of the IR.
//
// Exactness: values that are not tracked stop the evaluation (and leave the
// function as it was) instead of being guessed: an unmergeable branch on
// input data, a stack address used as data or stored elsewhere, an unresolved
// indirect jump or call, system calls, the budget. A stack byte no store
// wrote is one `mach.undef`: some value, the same wherever it is read.
//
// Loops: the bytecode is unrolled as it runs. Where a virtual branch on input
// data repeats, the evaluation is done again with a LoopPlan, which merges
// the paths that arrive at the same point of the virtual program; recursive
// virtual code becomes calls of the function it starts (EntryPoint).
//
// Writable globals: stores to constant addresses outside the stack are
// emitted (the side effect stays) and remembered byte by byte, so a later
// load of those bytes is the stored value (bytecode a run-once initializer
// decrypted into a global). A load of writable bytes no store wrote reads
// the memory token, unless the evaluation runs with assumptions: then such
// bytes hold their initial value from the image, and each one is recorded
// (`DevirtualizeStats::assumptions`) and stated with the result. Assumptions
// are only tried when the exact evaluation fails, and stop as soon as a
// store through an unknown address could have changed a global.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/VM/Devirtualize.h"

#include "kraftwerk/Dialect/Mach/MachOps.h"
#include "kraftwerk/Dialect/VM/VMDialect.h"
#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Target/Common/ArchState.h"
#include "kraftwerk/Target/Common/Convention.h"
#include "kraftwerk/Target/X86/Lifter.h"

#include "mlir/Dialect/Arith/IR/Arith.h"
#include "mlir/Dialect/ControlFlow/IR/ControlFlowOps.h"
#include "mlir/IR/Dominance.h"
#include "mlir/IR/IRMapping.h"
#include "mlir/IR/Matchers.h"
#include "mlir/Interfaces/SideEffectInterfaces.h"
#include "mlir/Pass/PassManager.h"
#include "mlir/Transforms/Passes.h"
#include "llvm/ADT/ScopeExit.h"
#include "llvm/ADT/SetOperations.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/KnownBits.h"

#include <functional>
#include <map>
#include <vector>

using namespace mlir;
using namespace kraftwerk;
using namespace kraftwerk::vm;

namespace {

std::optional<uint64_t> addrOf(Location loc) {
  auto nl = dyn_cast<NameLoc>(loc);
  if (!nl)
    return std::nullopt;
  StringRef n = nl.getName().getValue();
  n.consume_front("0x");
  uint64_t a;
  if (n.getAsInteger(16, a))
    return std::nullopt;
  return a;
}

/// Memory as the evaluation sees it: the bytes of the stack (entry sp +
/// offset) that stores wrote, and the emitted memory token for the rest.
/// A stack byte: byte `idx` of an emitted value, of a stack address
/// (entry sp + stackOff), of the caller's return address (retAddr), or
/// untracked (none of those).
struct Byte {
  Value v;
  std::optional<int64_t> stackOff;
  int64_t stackOff2 = 0; // when stackScale == 2 (StackSelect): false offset
  int8_t stackScale = 0; // +1: +sp+off, -1: -sp+off, 2: StackSelect(v ? off : off2)
  unsigned idx = 0;
  bool retAddr = false;

  bool operator==(const Byte &o) const {
    return v == o.v && stackOff == o.stackOff && stackOff2 == o.stackOff2 &&
           stackScale == o.stackScale && idx == o.idx && retAddr == o.retAddr;
  }
  bool operator!=(const Byte &o) const { return !(*this == o); }
};
struct PendingStore {
  Value addr;
  Value val;
  Location loc;
};
struct Memory {
  std::map<int64_t, Byte> bytes;    // the stack: entry sp + offset
  std::map<uint64_t, Byte> globals; // stored at constant addresses
  std::vector<PendingStore> pendingStores; // deferred stores inside evalDiamond
  bool unknownStore = false;        // a store through an unknown address
  bool externalCall = false;        // an external API call ran
  bool stackEscaped = false;        // a stack pointer escaped to an external call
  int64_t escapedFloor = INT64_MAX; // lowest sp-relative offset visible via token
  Value token;
};
using MemoryPtr = std::shared_ptr<const Memory>;

/// What an IR value is during the evaluation.
struct LV {
  enum Kind { None, Val, Stack, StackSelect, Mem, RetAddr } kind = None;
  Value v;           // Val: emitted value; StackSelect: i1 condition
  int64_t off = 0;   // Stack: scale * entry_sp + off; StackSelect: true offset
  int64_t off2 = 0;  // StackSelect: false offset
  int8_t scale = 1;  // Stack: +1 or -1 (closed under ~x and -x)
  MemoryPtr mem;     // Mem

  static LV val(Value v) { LV l; l.kind = Val; l.v = v; return l; }
  static LV stack(int64_t o, int8_t s = 1) {
    LV l; l.kind = Stack; l.off = o; l.scale = s; return l;
  }
  static LV stackSelect(Value cond, int64_t trueOff, int64_t falseOff) {
    if (trueOff == falseOff)
      return stack(trueOff, 1);
    LV l;
    l.kind = StackSelect;
    l.v = cond;
    l.off = trueOff;
    l.off2 = falseOff;
    return l;
  }
  static LV memory(MemoryPtr m) { LV l; l.kind = Mem; l.mem = std::move(m); return l; }
  static LV retAddr() { LV l; l.kind = RetAddr; return l; }
};

/// The state at the first virtual instruction of a function, in terms of its
/// inputs. Virtual calls enter a function's bytecode there, without its native
/// entry: a state that is this one for other inputs is a call of it.
struct EntryPoint {
  struct Slot {
    enum Kind {
      Any,    // untracked: nothing depends on it
      Opaque, // computed from inputs
      Arg,    // input `arg`, or byte `at` of it
      Const,  // `value`
      Stack,  // entry_sp * scale + at (byte `idx` of it)
      Ret,    // the return address
      Bits,   // bits that are 0 (-1), 1 (-2) or a one-bit input
    } kind = Any;
    unsigned arg = 0, idx = 0;
    int64_t at = 0;
    int8_t scale = 1;
    APInt value;
    SmallVector<int, 8> bits;
  };
  uint64_t function = 0;
  Block *block = nullptr; // the handler
  uint64_t data = 0;      // the position in the bytecode
  std::vector<Slot> regs;
  std::map<int64_t, Slot> bytes;
};
/// Parts of that state which differ at a virtual call. They must not matter:
/// the function is evaluated with them untracked.
struct EntryLoss {
  std::set<unsigned> regs;
  std::set<int64_t> bytes;
};

/// What the evaluated body of a function says about calls of it.
struct CallSummary {
  bool pure = false;             // it uses no memory but its own frame
  std::set<unsigned> unread;     // inputs it does not read
  std::set<unsigned> preserved;  // registers it returns as they were
  bool operator==(const CallSummary &o) const {
    return pure == o.pure && unread == o.unread && preserved == o.preserved;
  }
};

/// How virtual loops are kept as loops, learnt over several evaluations.
///
/// Each dispatch is a program point (`Key`: the handler, where the bytecode
/// was last read, the stack layout). A point reached twice becomes a header:
/// a block whose arguments are the parts of the state that differ between the
/// ways in. What differs is only known at the second arrival, so the
/// evaluation is repeated until no arrival finds a new difference (`dirty`).
/// A merged value that a jump turns out to need (a virtual return address)
/// is made part of the key instead (`control`).
struct LoopPlan {
  using Key = std::vector<uint64_t>;
  struct Slots {
    std::set<unsigned> regs, lostRegs;  // arguments; untracked from here on
    std::set<int64_t> bytes, lostBytes; // of the stack, the same
    // Those among the arguments that may be bits of a stack address.
    std::set<unsigned> addressRegs;
    std::set<int64_t> addressBytes;
    // Bits of the arguments that are not the same on all ways in, by the byte
    // of the stack or of the register; the others keep what is known of them.
    struct Open {
      uint8_t bits = 0;
      unsigned times = 0; // widened
    };
    std::map<std::pair<bool, int64_t>, Open> open;
    std::set<uint64_t> globals; // stored bytes no longer known
    bool unknownStore = false, externalCall = false, stackEscaped = false;
    int64_t escapedFloor = INT64_MAX;
  };
  struct Control {
    std::set<unsigned> regs;
    std::set<int64_t> bytes;
  };
  std::map<Key, Slots> headers;
  std::map<Key, Control> control; // by the key without control values
  bool dirty = false;

  // Recursion: virtual calls of functions whose entry point is known are
  // emitted as calls.
  struct Callee {
    EntryPoint entry;
    EntryLoss loss;
    bool verified = false; // it does not depend on what `loss` names
    CallSummary summary;
  };
  bool probe = false;      // stop at the first virtual instruction
  std::optional<EntryPoint> own;
  EntryLoss ownLoss;
  CallSummary ownSummary; // assumed of its inner calls, checked on the result
  bool calledItself = false;
  std::vector<Callee> callees;
  // Points reached again and again ever deeper in the stack.
  std::set<std::pair<Block *, uint64_t>> recursive;
};

/// The code lifted on the way, shared by all evaluations of a function.
struct LiftedCode {
  OwningOpRef<ModuleOp> module;
  std::map<uint64_t, func::FuncOp> lifted;
  std::map<uint64_t, func::FuncOp> fragments;
};

/// Lifts a threaded-dispatch handler/fragment on demand, keeping `ret` as
/// `mach.jump_indirect {kraftwerk.ret}` so VM exit returns can dispatch to
/// imports, continuations, or the caller's return address.
std::optional<func::FuncOp> liftFragmentOf(LiftedCode &code,
                                           const BinaryImage &image,
                                           uint64_t addr) {
  if (auto it = code.fragments.find(addr); it != code.fragments.end())
    return it->second;
  x86::LiftOptions lo;
  lo.stubUntranslatable = true;
  lo.retProbes = true;
  lo.maxBlocks = 8;
  auto f = x86::liftFunction(*code.module, image, addr,
                             llvm::formatv("frag_{0:x}", addr).str(), lo);
  if (failed(f))
    return std::nullopt;
  PassManager pm(code.module->getContext(), func::FuncOp::getOperationName());
  pm.addPass(createCanonicalizerPass());
  pm.addPass(createCSEPass());
  pm.addPass(createCanonicalizerPass());
  (void)pm.run(*f);
  code.fragments[addr] = *f;
  return *f;
}

struct ImportTarget {
  Value targetVal; // SSA value passed to mach.call
  std::string name;
  uint64_t key = 0; // IAT slot or thunk address (for diamond matching)
  CallSummary summary;
};

class Evaluator {
public:
  Evaluator(const BinaryImage &image, const common::ArchInfo *arch,
            const DevirtualizeOptions &opts, DevirtualizeStats &stats,
            OpBuilder &b, Value entrySp, Value entryMem, bool assume,
            bool flat, LiftedCode &code, LoopPlan *plan)
      : image(image), arch(arch), opts(opts), stats(stats), b(b),
        entrySp(entrySp), entryMem(entryMem), assume(assume), flat(flat),
        code(code), callees(code.module), lifted(code.lifted), plan(plan) {
    for (const auto &seg : image.segments())
      if (seg.name == ".loader_heap")
        loaderHeapRanges.push_back({seg.addr, seg.addr + seg.bytes.size()});
  }

  /// An integer SSA value that can take at most two constant values:
  /// either a single constant (`!cond`), or `cond ? cTrue : cFalse`.
  struct TwoValued {
    Value cond; // null => single constant cFalse
    APInt cTrue;
    APInt cFalse;
  };

  /// Evaluates the top-level function `f` into `out`, emitting multi-block CFG
  /// (`cf.cond_br` + `func.return`) whenever control flow splits on input data
  /// (either native branches or virtual conditional branches).
  bool runTop(func::FuncOp f, func::FuncOp out, ArrayRef<LV> args,
              uint64_t entry) {
    rootEntry = entry;
    struct Task {
      Block *outBlk;
      Block *blk;
      unsigned startOpIdx;
      DenseMap<Value, LV> env;
      Frame frame;
      std::optional<std::pair<uint64_t, uint64_t>> fetch;
      uint64_t data = 0;
      bool dispatched = false; // at the start of the code a jump went to
    };

    DenseMap<Value, LV> initEnv;
    Block *entrySrc = &f.front();
    for (auto [arg, lv] : llvm::zip(entrySrc->getArguments(), args))
      initEnv[arg] = lv;

    SmallVector<Task> worklist;
    worklist.push_back(Task{&out.front(), entrySrc, 0, std::move(initEnv),
                            Frame{entry, false, 0}, std::nullopt});

    const unsigned kMaxSplits = plan ? 4096 : 64;
    // How often each virtual branch split (its code and where the bytecode
    // was last read). One that keeps doing so is a loop or a recursion whose count
    // is up to the inputs: unrolling it does not end.
    constexpr unsigned kMaxSiteSplits = 8;
    std::map<std::pair<uint64_t, uint64_t>, unsigned> siteSplits;
    auto keepsSplitting = [&](Location loc) {
      auto at = addrOf(loc);
      if (plan || !at)
        return false;
      unsigned n = ++siteSplits[{*at, lastData}];
      mostSplits = std::max(mostSplits, n);
      if (n <= kMaxSiteSplits)
        return false;
      failAt("a virtual loop or recursion that depends on input data", loc);
      unrolled = true;
      return true;
    };

    auto forkOnCond = [&](Location loc, Value cond, Task &cur,
                          unsigned resumeOpIdx, Block *trueSrc,
                          const SmallVector<LV> *trueArgs, Block *falseSrc,
                          const SmallVector<LV> *falseArgs,
                          Value decided = Value(),
                          const TwoValued *values = nullptr) -> bool {
      if (keepsSplitting(loc))
        return false;
      if (++splits > kMaxSplits) {
        unrolled = true;
        failAt("too many virtual branches", loc);
        return false;
      }
      Block *trueBB = out.addBlock();
      Block *falseBB = out.addBlock();
      cf::CondBranchOp::create(b, loc, cond, trueBB, falseBB);

      auto makeTask = [&](Block *dstOut, Block *srcBlk,
                          const SmallVector<LV> *srcArgs, bool val) {
        b.setInsertionPointToEnd(dstOut);
        CondSubst sub(*this, cond, val, loc);
        // What the fork is about has a value now, however it was computed.
        if (decided)
          sub.memo[decided] = constant(val ? values->cTrue : values->cFalse, loc);
        // Blocks also use values of the blocks that dominate them.
        DenseMap<Value, LV> nextEnv;
        for (auto &[k, lv] : cur.env)
          nextEnv[k] = sub.substLV(lv);
        if (srcArgs)
          for (auto [a, lv] : llvm::zip(srcBlk->getArguments(), *srcArgs))
            nextEnv[a] = sub.substLV(lv);
        return Task{dstOut, srcBlk, srcArgs ? 0u : resumeOpIdx,
                    std::move(nextEnv), cur.frame, cur.fetch, lastData};
      };

      Task fTask = makeTask(falseBB, falseSrc, falseArgs, false);
      Task tTask = makeTask(trueBB, trueSrc, trueArgs, true);
      worklist.push_back(std::move(fTask));
      worklist.push_back(std::move(tTask));
      return true;
    };

    allowSplit = true;
    while (!worklist.empty()) {
      Task task = std::move(worklist.back());
      worklist.pop_back();
      b.setInsertionPointToEnd(task.outBlk);
      lastFetch = task.fetch;
      lastData = task.data;

      while (true) {
        if (std::exchange(task.dispatched, false) && plan &&
            !enterPoint(out, task.blk, task.env, task.frame)) {
          if (failure.empty())
            break;
          allowSplit = false;
          return false;
        }
        bool splitTriggered = false, entered = false;
        unsigned opIdx = 0;
        for (Operation &op : task.blk->without_terminator()) {
          if (opIdx < task.startOpIdx) {
            ++opIdx;
            continue;
          }
          pendingSplit = Value();
          if (!evalOp(op, task.env, task.frame, /*depth=*/0)) {
            if (pendingCall) {
              // Flat calls: the callee's code goes on in this frame.
              auto [target, state] = std::move(*pendingCall);
              pendingCall.reset();
              auto frag = liftFragment(target);
              if (!frag) {
                failAt(llvm::formatv("a call to {0:x} that cannot be lifted",
                                     target)
                           .str(),
                       op.getLoc());
                allowSplit = false;
                return false;
              }
              task.env.clear();
              task.blk = &frag->front();
              for (auto [arg, lv] :
                   llvm::zip(task.blk->getArguments(), state))
                task.env[arg] = lv;
              task.startOpIdx = 0;
              entered = true;
              break;
            }
            if (pendingSplit) {
              task.fetch = lastFetch;
              if (!forkOnCond(op.getLoc(), pendingSplit, task, opIdx, task.blk,
                              nullptr, task.blk, nullptr, pendingValue, &pendingValues)) {
                allowSplit = false;
                return false;
              }
              splitTriggered = true;
              break;
            }
            allowSplit = false;
            return false;
          }
          traceLost(op, task.env);
          ++opIdx;
        }
        if (splitTriggered)
          break;
        if (entered)
          continue;

        task.fetch = lastFetch;
        Operation *term = task.blk->getTerminator();
        if (auto ret = dyn_cast<func::ReturnOp>(term)) {
          SmallVector<LV> outVals;
          for (Value v : ret.getOperands())
            outVals.push_back(task.env.lookup(v));
          if (task.frame.entered)
            emitVMExit(term->getLoc(), task.frame);
          if (!emitReturn(term->getLoc(), outVals)) {
            allowSplit = false;
            return false;
          }
          break;
        }

        Block *next = nullptr;
        SmallVector<LV> nextVals;
        if (auto br = dyn_cast<cf::BranchOp>(term)) {
          next = br.getDest();
          for (Value v : br.getDestOperands())
            nextVals.push_back(task.env.lookup(v));
        } else if (auto cbr = dyn_cast<cf::CondBranchOp>(term)) {
          LV condLV = task.env.lookup(cbr.getCondition());
          auto c = constOf(condLV);
          if (!c && condLV.kind == LV::Val && !containsUntracked(condLV.v) &&
              opts.resolve.proveCondition) {
            if (auto proven = opts.resolve.proveCondition(condLV.v))
              c = APInt(1, *proven ? 1 : 0);
          }
          if (c) {
            bool taken = !c->isZero();
            next = taken ? cbr.getTrueDest() : cbr.getFalseDest();
            auto ops =
                taken ? cbr.getTrueDestOperands() : cbr.getFalseDestOperands();
            for (Value v : ops)
              nextVals.push_back(task.env.lookup(v));
          } else {
            Value condVal =
                (condLV.kind == LV::Val && !containsUntracked(condLV.v))
                    ? condLV.v
                    : Value();
            auto merged = evalDiamond(cbr, condVal, task.env, task.frame, 0);
            if (merged) {
              if (merged->kind == DiamondMerge::Block) {
                next = merged->blk;
                nextVals = std::move(merged->vals);
              } else if (merged->kind == DiamondMerge::Return) {
                if (task.frame.entered)
                  emitVMExit(merged->loc, task.frame);
                if (!emitReturn(merged->loc, merged->vals)) {
                  allowSplit = false;
                  return false;
                }
                break;
              } else {
                if (merged->target.kind == LV::Val && !constOf(merged->target) &&
                    !containsUntracked(merged->target.v) &&
                    !matchImportTarget(merged->target)) {
                  if (auto tv = matchTwoValued(merged->target.v, merged->loc);
                      tv && tv->cond && !containsUntracked(tv->cond) &&
                      tv->cTrue != tv->cFalse) {
                    if (keepsSplitting(merged->loc)) {
                      allowSplit = false;
                      return false;
                    }
                    if (++splits > kMaxSplits) {
                      unrolled = true;
                      failAt("too many virtual branches", merged->loc);
                      allowSplit = false;
                      return false;
                    }
                    Block *trueBB = out.addBlock();
                    Block *falseBB = out.addBlock();
                    cf::CondBranchOp::create(b, merged->loc, tv->cond, trueBB,
                                             falseBB);
                    auto pushArm = [&](Block *dstOut, bool val,
                                       const APInt &dstPc) -> bool {
                      b.setInsertionPointToEnd(dstOut);
                      CondSubst sub(*this, tv->cond, val, merged->loc);
                      SmallVector<LV> armVals;
                      armVals.reserve(merged->vals.size());
                      for (const LV &lv : merged->vals)
                        armVals.push_back(sub.substLV(lv));
                      Frame armFrame = task.frame;
                      DenseMap<Value, LV> armEnv;
                      Block *armBlk = nullptr;
                      LV armTgt = LV::val(constant(dstPc, merged->loc));
                      lastFetch = task.fetch;
                      auto jumped = handleIndirectJump(
                          merged->loc, merged->isRet, armTgt, armVals, armFrame,
                          armEnv, armBlk);
                      if (jumped == JumpOutcome::Failed)
                        return false;
                      if (jumped == JumpOutcome::Returned)
                        return emitReturn(merged->loc, armVals);
                      worklist.push_back(Task{dstOut, armBlk, 0,
                                              std::move(armEnv), armFrame,
                                              lastFetch, lastData, true});
                      return true;
                    };
                    if (!pushArm(falseBB, false, tv->cFalse) ||
                        !pushArm(trueBB, true, tv->cTrue)) {
                      allowSplit = false;
                      return false;
                    }
                    break;
                  }
                }
                auto jumped = handleIndirectJump(
                    merged->loc, merged->isRet, merged->target, merged->vals,
                    task.frame, task.env, task.blk);
                if (jumped == JumpOutcome::Failed) {
                  allowSplit = false;
                  return false;
                }
                if (jumped == JumpOutcome::Returned) {
                  if (!emitReturn(merged->loc, merged->vals)) {
                    allowSplit = false;
                    return false;
                  }
                  break;
                }
                task.startOpIdx = 0;
                task.dispatched = true;
                continue;
              }
            } else if (condVal) {
              SmallVector<LV> tOps, fOps;
              for (Value v : cbr.getTrueDestOperands())
                tOps.push_back(task.env.lookup(v));
              for (Value v : cbr.getFalseDestOperands())
                fOps.push_back(task.env.lookup(v));
              if (!forkOnCond(cbr.getLoc(), condVal, task, 0,
                              cbr.getTrueDest(), &tOps, cbr.getFalseDest(),
                              &fOps)) {
                allowSplit = false;
                return false;
              }
              break;
            } else {
              fail("a branch on untracked data", term);
              allowSplit = false;
              return false;
            }
          }
        } else if (auto sw = dyn_cast<cf::SwitchOp>(term)) {
          auto c = constOf(task.env.lookup(sw.getFlag()));
          if (!c) {
            LV flv = task.env.lookup(sw.getFlag());
            if (flv.kind == LV::Val && !containsUntracked(flv.v)) {
              if (auto tv = matchTwoValued(flv.v, sw.getLoc());
                  tv && tv->cond && !containsUntracked(tv->cond)) {
                if (!forkOnCond(sw.getLoc(), tv->cond, task, opIdx, task.blk,
                                nullptr, task.blk, nullptr, flv.v, &*tv)) {
                  allowSplit = false;
                  return false;
                }
                break;
              }
            }
            fail("a switch on input data", term);
            allowSplit = false;
            return false;
          }
          next = sw.getDefaultDestination();
          auto ops = sw.getDefaultOperands();
          if (auto cases = sw.getCaseValues()) {
            unsigned i = 0;
            for (const APInt &k : cases->getValues<APInt>()) {
              if (k == c->zextOrTrunc(k.getBitWidth())) {
                next = sw.getCaseDestinations()[i];
                ops = sw.getCaseOperands(i);
                break;
              }
              ++i;
            }
          }
          for (Value v : ops)
            nextVals.push_back(task.env.lookup(v));
          if (isDispatch(sw.getFlag()))
            noteDispatch(term, *c, task.frame);
        } else if (auto jmp = dyn_cast<mach::JumpIndirectOp>(term)) {
          LV tgt = task.env.lookup(jmp.getTarget());
          if (tgt.kind == LV::Val && !constOf(tgt) && !containsUntracked(tgt.v) &&
              !matchImportTarget(tgt)) {
            if (auto tv = matchTwoValued(tgt.v, jmp.getLoc());
                tv && tv->cond && !containsUntracked(tv->cond) &&
                tv->cTrue != tv->cFalse) {
              if (!forkOnCond(jmp.getLoc(), tv->cond, task, opIdx, task.blk,
                              nullptr, task.blk, nullptr, tgt.v, &*tv)) {
                allowSplit = false;
                return false;
              }
              break;
            }
          }
          SmallVector<LV> stateVals;
          for (Value v : jmp.getState())
            stateVals.push_back(task.env.lookup(v));
          bool isRet = jmp->hasAttr("kraftwerk.ret");
          auto jumped = handleIndirectJump(jmp.getLoc(), isRet, tgt, stateVals,
                                           task.frame, task.env, task.blk);
          if (jumped == JumpOutcome::Failed) {
            allowSplit = false;
            return false;
          }
          if (jumped == JumpOutcome::Returned) {
            if (!emitReturn(jmp.getLoc(), stateVals)) {
              allowSplit = false;
              return false;
            }
            break;
          }
          task.startOpIdx = 0;
          task.dispatched = true;
          continue;
        } else {
          fail(("a terminator it does not evaluate: " +
                term->getName().getStringRef())
                   .str(),
               term);
          allowSplit = false;
          return false;
        }

        for (auto [arg, lv] : llvm::zip(next->getArguments(), nextVals))
          task.env[arg] = lv;
        task.blk = next;
        task.startOpIdx = 0;
      }
    }
    allowSplit = false;
    return !plan || !plan->dirty;
  }

  /// Evaluates `f` from its entry with `args`; the returned state.
  std::optional<SmallVector<LV>> run(func::FuncOp f, ArrayRef<LV> args,
                                     unsigned depth, uint64_t entry) {
    DenseMap<Value, LV> env;
    Block *blk = &f.front();
    for (auto [arg, lv] : llvm::zip(blk->getArguments(), args))
      env[arg] = lv;
    Frame frame{entry, false, 0};
    // Where the call that led here wants to be returned to. Virtual machines
    // enter through calls that never return: the return address is their
    // key, and the last `ret` goes to the caller of it all.
    std::optional<uint64_t> next;
    if (arch->callPushBytes)
      if (auto a = poppedAddress(args, 0))
        next = *a;
    auto returns = [&](ArrayRef<LV> state, Location loc) {
      if (!arch->callPushBytes || !next)
        return true;
      auto popped = poppedAddress(state, -popBytes(loc));
      if (popped && *popped == *next)
        return true;
      failAt("a callee that does not return to its caller", loc);
      return false;
    };
    while (true) {
      for (Operation &op : blk->without_terminator())
        if (!evalOp(op, env, frame, depth))
          return std::nullopt;
      Operation *term = blk->getTerminator();
      if (auto ret = dyn_cast<func::ReturnOp>(term)) {
        SmallVector<LV> out;
        for (Value v : ret.getOperands())
          out.push_back(env.lookup(v));
        if (!returns(out, term->getLoc()))
          return std::nullopt;
        if (frame.entered)
          emitVMExit(term->getLoc(), frame);
        return out;
      }
      Block *next = nullptr;
      SmallVector<LV> nextVals;
      if (auto br = dyn_cast<cf::BranchOp>(term)) {
        next = br.getDest();
        for (Value v : br.getDestOperands())
          nextVals.push_back(env.lookup(v));
      } else if (auto cbr = dyn_cast<cf::CondBranchOp>(term)) {
        LV condLV = env.lookup(cbr.getCondition());
        auto c = constOf(condLV);
        if (!c && condLV.kind == LV::Val && !containsUntracked(condLV.v) &&
            opts.resolve.proveCondition) {
          if (auto proven = opts.resolve.proveCondition(condLV.v))
            c = APInt(1, *proven ? 1 : 0);
        }
        if (c) {
          bool taken = !c->isZero();
          next = taken ? cbr.getTrueDest() : cbr.getFalseDest();
          auto ops =
              taken ? cbr.getTrueDestOperands() : cbr.getFalseDestOperands();
          for (Value v : ops)
            nextVals.push_back(env.lookup(v));
        } else {
          Value condVal =
              (condLV.kind == LV::Val && !containsUntracked(condLV.v))
                  ? condLV.v
                  : Value();
          auto merged = evalDiamond(cbr, condVal, env, frame, depth);
          if (!merged)
            return fail(condVal ? "a branch on input data"
                                : "a branch on untracked data",
                        term);
          if (merged->kind == DiamondMerge::Block) {
            next = merged->blk;
            nextVals = std::move(merged->vals);
          } else if (merged->kind == DiamondMerge::Return) {
            if (!returns(merged->vals, merged->loc))
              return std::nullopt;
            if (frame.entered)
              emitVMExit(merged->loc, frame);
            return merged->vals;
          } else {
            // Merged at a common JumpIndirect target.
            auto jumped = handleIndirectJump(merged->loc, merged->isRet,
                                             merged->target, merged->vals,
                                             frame, env, blk);
            if (jumped == JumpOutcome::Failed)
              return std::nullopt;
            if (jumped == JumpOutcome::Returned) {
              failAt("a callee that does not return to its caller",
                     merged->loc);
              return std::nullopt;
            }
            continue;
          }
        }
      } else if (auto sw = dyn_cast<cf::SwitchOp>(term)) {
        auto c = constOf(env.lookup(sw.getFlag()));
        if (!c)
          return fail("a switch on input data", term);
        next = sw.getDefaultDestination();
        auto ops = sw.getDefaultOperands();
        if (auto cases = sw.getCaseValues()) {
          unsigned i = 0;
          for (const APInt &k : cases->getValues<APInt>()) {
            if (k == c->zextOrTrunc(k.getBitWidth())) {
              next = sw.getCaseDestinations()[i];
              ops = sw.getCaseOperands(i);
              break;
            }
            ++i;
          }
        }
        for (Value v : ops)
          nextVals.push_back(env.lookup(v));
        if (isDispatch(sw.getFlag()))
          noteDispatch(term, *c, frame);
      } else if (auto jmp = dyn_cast<mach::JumpIndirectOp>(term)) {
        LV tgt = env.lookup(jmp.getTarget());
        SmallVector<LV> stateVals;
        for (Value v : jmp.getState())
          stateVals.push_back(env.lookup(v));
        bool isRet = jmp->hasAttr("kraftwerk.ret");
        auto jumped = handleIndirectJump(jmp.getLoc(), isRet, tgt, stateVals,
                                         frame, env, blk);
        if (jumped == JumpOutcome::Failed)
          return std::nullopt;
        if (jumped == JumpOutcome::Returned) {
          // To the caller of the whole function, past the call that led here.
          failAt("a callee that does not return to its caller", jmp.getLoc());
          return std::nullopt;
        }
        continue;
      } else {
        return fail(("a terminator it does not evaluate: " +
                     term->getName().getStringRef())
                        .str(),
                    term);
      }
      for (auto [arg, lv] : llvm::zip(next->getArguments(), nextVals))
        env[arg] = lv;
      blk = next;
    }
  }

  std::string failure;
  // A branch on input data was followed too often to unroll it.
  bool unrolled = false;
  unsigned mostSplits = 0; // of one virtual branch
  unsigned splits = 0;     // of all

  void recordEnvAssumptions() const {
    if (assumedRdtsc)
      stats.envAssumptions.push_back(
          llvm::formatv("rdtsc = 0 ({0} {1})", assumedRdtsc,
                        assumedRdtsc == 1 ? "query" : "queries")
              .str());
    for (const std::string &name : assumedCalls)
      stats.envAssumptions.push_back(
          "the virtual machine behaves the same deeper in the stack (virtual "
          "calls of " + name + ")");
    for (uint32_t leaf : assumedCpuid)
      stats.envAssumptions.push_back(
          llvm::formatv("cpuid({0:x}) from loader CPU", leaf).str());
    for (const std::string &name : assumedNoBreakpoints)
      stats.envAssumptions.push_back("no 0xCC breakpoint on " + name);
  }

private:
  /// The bytes the `ret` at `loc` takes off the stack.
  int64_t popBytes(Location loc) const {
    int64_t n = arch->callPushBytes;
    auto at = addrOf(loc);
    if (!at)
      return n;
    ArrayRef<uint8_t> code = image.bytesAt(*at);
    while (!code.empty() && (code[0] == 0xf2 || code[0] == 0xf3)) // bnd, rep
      code = code.drop_front();
    if (code.size() >= 3 && code[0] == 0xc2)
      n += code[1] | code[2] << 8;
    return n;
  }

  /// The constant in the stack slot at sp + `delta`, if there is one.
  std::optional<uint64_t> poppedAddress(ArrayRef<LV> state,
                                        int64_t delta) const {
    const LV &sp = state[arch->spIdx], &mem = state[arch->memIdx];
    if (sp.kind != LV::Stack || sp.scale != 1 || mem.kind != LV::Mem)
      return std::nullopt;
    uint64_t address = 0;
    for (unsigned i = 0; i < arch->callPushBytes; ++i) {
      auto it = mem.mem->bytes.find(sp.off + delta + i);
      APInt k;
      if (it == mem.mem->bytes.end() || it->second.retAddr ||
          it->second.stackOff || !it->second.v ||
          !matchPattern(it->second.v, m_ConstantInt(&k)) ||
          k.getBitWidth() < 8 * (it->second.idx + 1))
        return std::nullopt;
      address |= k.extractBitsAsZExtValue(8, 8 * it->second.idx) << (8 * i);
    }
    return address;
  }

  struct Frame {
    uint64_t entry;
    bool entered;
    unsigned insns;
  };

  enum class JumpOutcome { Continue, Returned, Failed };

  struct DiamondMerge {
    enum Kind { Block, Return, IndirectJump } kind = Block;
    mlir::Block *blk = nullptr;
    Location loc;
    bool isRet = false;
    LV target;
    SmallVector<LV> vals;
    DiamondMerge(Location l) : loc(l) {}
  };

  const BinaryImage &image;
  const common::ArchInfo *arch;
  const DevirtualizeOptions &opts;
  DevirtualizeStats &stats;
  OpBuilder &b;
  uint64_t rootEntry = 0;
  Value entrySp;
  Value entryMem;
  DenseSet<Value> stackArgs; // block arguments that may be bits of it
  Value stackBitsSym; // entry_sp as a number (see stackBits)
  Value retAddrSym; // lazy load of [entry_sp] if the VM inspects *retAddr
  bool assume; // writable bytes not yet written hold their image value
  bool flat; // calls as push and jump, every `ret` as a jump
  unsigned assumedRdtsc = 0;
  std::set<uint32_t> assumedCpuid;
  std::set<std::string> assumedNoBreakpoints;
  std::set<uint64_t> interpreterCallees;
  SmallVector<std::pair<uint64_t, uint64_t>, 2> loaderHeapRanges;
  int64_t minMaterializedStackOff = INT64_MAX;

  bool isLoaderHeap(uint64_t a) const {
    for (auto [lo, hi] : loaderHeapRanges)
      if (a >= lo && a < hi)
        return true;
    return false;
  }

  bool exprUsesValue(Value root, Value needle) const {
    if (!root || !needle)
      return false;
    SmallVector<Value> work{root};
    DenseSet<Value> seen;
    while (!work.empty() && seen.size() < 64) {
      Value cur = work.pop_back_val();
      if (cur == needle)
        return true;
      if (!cur || !seen.insert(cur).second)
        continue;
      if (Operation *d = cur.getDefiningOp())
        for (Value o : d->getOperands())
          work.push_back(o);
    }
    return false;
  }
  unsigned diamondDepth = 0;
  bool allowSplit = false;
  Value pendingSplit;
  Value pendingValue; // that gets one of `pendingValues` by it
  TwoValued pendingValues;
  LiftedCode &code;
  OwningOpRef<ModuleOp> &callees;
  std::map<uint64_t, func::FuncOp> &lifted;
  LoopPlan *plan; // null: loops are unrolled

  /// Substitutes a known boolean condition `cond == val` into emitted SSA
  /// values and `LV` states, folding `arith.select`, `StackSelect`, and pure
  /// ops that depend on `cond`.
  struct CondSubst {
    Evaluator &ev;
    Value cond;
    bool condVal;
    Location loc;
    DenseMap<Value, Value> memo;
    // If `cond` is a bit of a value: what is known with that bit decided
    // (others may mask the same bit out of the value, not slice it).
    DenseMap<Value, llvm::KnownBits> known;

    CondSubst(Evaluator &ev, Value cond, bool condVal, Location loc)
        : ev(ev), cond(cond), condVal(condVal), loc(loc) {
      Value c = ev.constant(APInt(1, condVal ? 1 : 0), loc);
      memo[cond] = c;
      // If cond is `!base`, also bind `base = !condVal`.
      if (auto xo = cond.getDefiningOp<arith::XOrIOp>()) {
        APInt k;
        if (matchPattern(xo.getRhs(), m_ConstantInt(&k)) && k.isAllOnes())
          memo[xo.getLhs()] = ev.constant(APInt(1, condVal ? 0 : 1), loc);
        else if (matchPattern(xo.getLhs(), m_ConstantInt(&k)) && k.isAllOnes())
          memo[xo.getRhs()] = ev.constant(APInt(1, condVal ? 0 : 1), loc);
      }
      bool one = condVal;
      Value bit = cond;
      for (auto xo = bit.getDefiningOp<arith::XOrIOp>(); xo;
           xo = bit.getDefiningOp<arith::XOrIOp>()) {
        if (!matchPattern(xo.getRhs(), m_One()))
          break;
        one = !one;
        bit = xo.getLhs();
      }
      if (auto slice = bit.getDefiningOp<mach::SliceOp>()) {
        llvm::KnownBits of = ev.knownBits(slice.getInput());
        (one ? of.One : of.Zero).setBit(slice.getOffset());
        if (!of.hasConflict())
          known[slice.getInput()] = of;
      }
    }

    Value substVal(Value v, unsigned depth = 0) {
      if (!v)
        return v;
      if (auto it = memo.find(v); it != memo.end())
        return it->second;
      if (depth > kMaxBitDepth)
        return v;
      Operation *def = v.getDefiningOp();
      if (!def || def->getNumResults() != 1 || !isMemoryEffectFree(def))
        return memo[v] = v;
      if (!known.empty() && isa<IntegerType>(v.getType()) &&
          !isa<arith::ConstantOp>(def)) {
        llvm::KnownBits bits = ev.knownBits(v, known, 0);
        if (bits.isConstant())
          return memo[v] = ev.constant(bits.getConstant(), loc);
      }

      if (auto sel = dyn_cast<arith::SelectOp>(def)) {
        Value sc = substVal(sel.getCondition(), depth + 1);
        APInt ck;
        if (matchPattern(sc, m_ConstantInt(&ck))) {
          Value chosen =
              substVal(ck.isZero() ? sel.getFalseValue() : sel.getTrueValue(),
                       depth + 1);
          return memo[v] = chosen;
        }
        Value st = substVal(sel.getTrueValue(), depth + 1);
        Value sf = substVal(sel.getFalseValue(), depth + 1);
        if (sc == sel.getCondition() && st == sel.getTrueValue() &&
            sf == sel.getFalseValue())
          return memo[v] = v;
        return memo[v] = arith::SelectOp::create(ev.b, loc, sc, st, sf);
      }

      IRMapping map;
      bool changed = false;
      for (Value o : def->getOperands()) {
        Value no = substVal(o, depth + 1);
        if (no != o)
          changed = true;
        map.map(o, no);
      }
      if (!changed)
        return memo[v] = v;

      Operation *c = ev.b.clone(*def, map);
      SmallVector<OpFoldResult> folded;
      bool done = succeeded(c->fold(folded));
      if (done && folded.empty()) // changed in place: once more
        done = succeeded(c->fold(folded));
      if (done && folded.size() == 1) {
        Value res;
        if (auto fv = dyn_cast<Value>(folded[0]))
          res = fv;
        else if (auto attr = dyn_cast<Attribute>(folded[0]))
          res = arith::ConstantOp::create(ev.b, loc, v.getType(),
                                          cast<TypedAttr>(attr));
        if (res) {
          c->erase();
          return memo[v] = res;
        }
      }
      return memo[v] = c->getResult(0);
    }

    Byte substByte(const Byte &byte) {
      Byte out = byte;
      if (out.stackScale == 2 && out.v) {
        Value sc = substVal(out.v);
        APInt ck;
        if (matchPattern(sc, m_ConstantInt(&ck))) {
          out.v = Value();
          out.stackOff = ck.isZero() ? out.stackOff2 : *out.stackOff;
          out.stackOff2 = 0;
          out.stackScale = 1;
        } else {
          out.v = sc;
        }
      } else if (out.v) {
        out.v = substVal(out.v);
      }
      return out;
    }

    LV substLV(const LV &lv) {
      switch (lv.kind) {
      case LV::None:
      case LV::Stack:
      case LV::RetAddr:
        return lv;
      case LV::StackSelect: {
        Value sc = substVal(lv.v);
        APInt ck;
        if (matchPattern(sc, m_ConstantInt(&ck)))
          return LV::stack(ck.isZero() ? lv.off2 : lv.off, 1);
        return LV::stackSelect(sc, lv.off, lv.off2);
      }
      case LV::Val:
        return LV::val(substVal(lv.v));
      case LV::Mem: {
        auto m = std::make_shared<Memory>(*lv.mem);
        for (auto &[off, byte] : m->bytes)
          byte = substByte(byte);
        for (auto &[addr, byte] : m->globals)
          byte = substByte(byte);
        return LV::memory(m);
      }
      }
      return lv;
    }
  };

  bool emitReturn(Location loc, ArrayRef<LV> outVals) {
    Block *entry = entrySp.getParentBlock();
    SmallVector<Value> rets;
    for (auto [i, lv] : llvm::enumerate(outVals)) {
      switch (lv.kind) {
      case LV::Val:
        if (containsUntracked(lv.v)) {
          if (i < arch->flagIdx0 || i >= arch->flagIdx0 + arch->numFlags) {
            failAt(llvm::formatv("an untracked value is returned ({0})",
                                 arch->valueName(i))
                       .str(),
                   loc);
            return false;
          }
          rets.push_back(arith::ConstantOp::create(
              b, loc, entry->getArgument(i).getType(),
              b.getIntegerAttr(entry->getArgument(i).getType(), 0)));
        } else {
          rets.push_back(lv.v);
        }
        break;
      case LV::Mem:
        rets.push_back(lv.mem->token);
        break;
      case LV::Stack: {
        Value offC = arith::ConstantOp::create(b, loc, b.getI64Type(),
                                               b.getI64IntegerAttr(lv.off));
        rets.push_back(lv.scale == 1
                           ? Value(arith::AddIOp::create(b, loc, entrySp, offC))
                           : Value(arith::SubIOp::create(b, loc, offC, entrySp)));
        break;
      }
      case LV::StackSelect: {
        Value tOff = arith::ConstantOp::create(b, loc, b.getI64Type(),
                                               b.getI64IntegerAttr(lv.off));
        Value fOff = arith::ConstantOp::create(b, loc, b.getI64Type(),
                                               b.getI64IntegerAttr(lv.off2));
        Value selOff = arith::SelectOp::create(b, loc, lv.v, tOff, fOff);
        rets.push_back(arith::AddIOp::create(b, loc, entrySp, selOff));
        break;
      }
      case LV::None:
      case LV::RetAddr:
        if (i < arch->flagIdx0 || i >= arch->flagIdx0 + arch->numFlags) {
          failAt(llvm::formatv("an untracked value is returned ({0})",
                               arch->valueName(i))
                     .str(),
                 loc);
          return false;
        }
        rets.push_back(arith::ConstantOp::create(
            b, loc, entry->getArgument(i).getType(),
            b.getIntegerAttr(entry->getArgument(i).getType(), 0)));
        break;
      }
    }
    func::ReturnOp::create(b, loc, rets);
    return true;
  }
  DenseSet<Value> untrackedUndefs;
  mutable DenseMap<Value, bool> untrackedIn; // see containsUntracked
  // The last byte fetched from memory (the opcode before a dispatch):
  // address and value.
  std::optional<std::pair<uint64_t, uint64_t>> lastFetch;
  // Where constant data was last read, pointers (handler tables) aside: the
  // position in the bytecode, also right after a virtual jump.
  uint64_t lastData = 0;
  std::nullopt_t fail(const std::string &why, Operation *at = nullptr) {
    if (failure.empty()) {
      failure = why;
      if (at)
        if (auto a = addrOf(at->getLoc()))
          failure += llvm::formatv(" at {0:x}", *a).str();
    }
    return std::nullopt;
  }

  std::nullopt_t failAt(const std::string &why, Location loc) {
    if (failure.empty()) {
      failure = why;
      if (auto a = addrOf(loc))
        failure += llvm::formatv(" at {0:x}", *a).str();
    }
    return std::nullopt;
  }

  void emitVMExit(Location loc, Frame &frame) {
    ExitOp::create(b, loc, b.getI64IntegerAttr(frame.insns));
    frame.entered = false;
    frame.insns = 0;
  }

  static std::optional<APInt> constOf(const LV &lv) {
    APInt k;
    if (lv.kind == LV::Val && lv.v && matchPattern(lv.v, m_ConstantInt(&k)))
      return k;
    return std::nullopt;
  }

  Value constant(const APInt &v, Location loc) {
    return arith::ConstantOp::create(
        b, loc, b.getIntegerType(v.getBitWidth()),
        b.getIntegerAttr(b.getIntegerType(v.getBitWidth()), v));
  }

  Value makeUntrackedUndef(Type ty, Location loc) {
    Value u = mach::UndefOp::create(b, loc, ty);
    untrackedUndefs.insert(u);
    return u;
  }

  bool containsUntracked(Value root) const {
    if (untrackedUndefs.empty() || !root)
      return false;
    // Bottom up, each value once: the answers are kept.
    SmallVector<Value> work{root};
    while (!work.empty()) {
      Value v = work.back();
      if (untrackedIn.count(v)) {
        work.pop_back();
        continue;
      }
      Operation *def = v.getDefiningOp();
      bool found = untrackedUndefs.contains(v), open = false;
      if (!found && def &&
          !isa<arith::ConstantOp, mach::LoadOp, mach::CallOp, mach::OpaqueOp>(
              def))
        for (Value x : def->getOperands()) {
          auto known = untrackedIn.find(x);
          if (known == untrackedIn.end()) {
            work.push_back(x);
            open = true;
          } else {
            found |= known->second;
          }
        }
      if (open && !found)
        continue;
      untrackedIn[v] = found;
    }
    return untrackedIn.lookup(root);
  }

  /// Extract a single byte from `v` when storing to stack, returning an
  /// untracked Byte{} if that byte comes solely from an untracked undef.
  Byte stackByteOf(Value v, unsigned byteIdx) const {
    if (!untrackedUndefs.empty()) {
      // Peel mach::InsertOp chains to see whether byte `byteIdx` is clean.
      unsigned bitOff = byteIdx * 8;
      Value cur = v;
      while (cur) {
        if (untrackedUndefs.contains(cur))
          return Byte{};
        if (auto ins = cur.getDefiningOp<mach::InsertOp>()) {
          unsigned io = ins.getOffset();
          unsigned iw = ins.getValue().getType().getIntOrFloatBitWidth();
          if (bitOff >= io && bitOff + 8 <= io + iw) {
            cur = ins.getValue();
            bitOff -= io;
            continue;
          }
          if (bitOff + 8 <= io || bitOff >= io + iw) {
            cur = ins.getDest();
            continue;
          }
        }
        break;
      }
      if (cur != v && bitOff % 8 == 0 && !containsUntracked(cur))
        return Byte{cur, std::nullopt, 0, 0, bitOff / 8, false};
      if (containsUntracked(cur))
        return Byte{};
    }
    return Byte{v, std::nullopt, 0, 0, byteIdx, false};
  }

  /// A dispatch: the switch decides on a value loaded from memory (the
  /// handler table), possibly extended.
public:
  static bool isDispatch(Value flag) {
    for (unsigned i = 0; i < 6 && flag; ++i) {
      Operation *d = flag.getDefiningOp();
      if (!d)
        return false;
      if (isa<mach::LoadOp>(d))
        return true;
      if (isa<arith::ExtUIOp, arith::ExtSIOp, arith::TruncIOp, arith::ShLIOp,
              arith::ShRUIOp>(d))
        flag = d->getOperand(0);
      else if (isa<arith::AddIOp, arith::SubIOp, arith::XOrIOp, arith::OrIOp>(d))
        flag = d->getOperand(0).getDefiningOp<mach::LoadOp>() ? d->getOperand(0)
               : d->getOperand(1).getDefiningOp<mach::LoadOp>()
                   ? d->getOperand(1)
                   : d->getOperand(0);
      else
        return false;
    }
    return false;
  }

private:
  void noteDispatch(Location loc, const APInt &target, Frame &frame) {
    if (!lastFetch)
      return;
    if (!frame.entered) {
      frame.entered = true;
      ++stats.interpreters;
      EnterOp::create(b, loc, b.getI64IntegerAttr(int64_t(frame.entry)),
                      b.getI64IntegerAttr(int64_t(lastFetch->first)));
    }
    InsnOp::create(b, loc, b.getI64IntegerAttr(int64_t(lastFetch->first)),
                   b.getI64IntegerAttr(int64_t(lastFetch->second)),
                   b.getI64IntegerAttr(int64_t(target.getZExtValue())),
                   b.getI64IntegerAttr(int64_t(addrOf(loc).value_or(0))));
    ++frame.insns;
    ++stats.insns;
    lastFetch.reset();
  }

  void noteDispatch(Operation *op, const APInt &target, Frame &frame) {
    noteDispatch(op->getLoc(), target, frame);
  }

  x86::Convention effectiveConvention() const {
    x86::Convention conv = opts.resolve.stack.convention;
    if (conv != x86::Convention::None)
      return conv;
    if (arch->arch == common::Arch::X86_64)
      return image.isPE() ? x86::Convention::Win64 : x86::Convention::SysV;
    if (arch->arch == common::Arch::X86_32)
      return x86::Convention::Cdecl;
    return x86::Convention::SysV;
  }

  Value getRetAddrSym(Location loc) {
    if (!retAddrSym) {
      OpBuilder::InsertionGuard g(b);
      Block *blk = entrySp.getParentBlock();
      if (blk->empty())
        b.setInsertionPointToStart(blk);
      else
        b.setInsertionPoint(&blk->front());
      retAddrSym = mach::LoadOp::create(
          b, loc, b.getIntegerType(arch->pointerBytes * 8), entryMem, entrySp);
    }
    return retAddrSym;
  }

  bool exprReadsAddr(Value root, Value addr) const {
    SmallVector<Value> work{root};
    DenseSet<Value> seen;
    while (!work.empty() && seen.size() < 64) {
      Value cur = work.pop_back_val();
      if (!cur || !seen.insert(cur).second)
        continue;
      if (auto ld = cur.getDefiningOp<mach::LoadOp>()) {
        if (sameValue(ld.getAddr(), addr))
          return true;
        continue;
      }
      if (Operation *d = cur.getDefiningOp())
        for (Value o : d->getOperands())
          work.push_back(o);
    }
    return false;
  }

  bool exprReadsConstAddr(Value root, uint64_t addr) const {
    SmallVector<Value> work{root};
    DenseSet<Value> seen;
    while (!work.empty() && seen.size() < 64) {
      Value cur = work.pop_back_val();
      if (!cur || !seen.insert(cur).second)
        continue;
      if (auto ld = cur.getDefiningOp<mach::LoadOp>()) {
        APInt c;
        if (matchPattern(ld.getAddr(), m_ConstantInt(&c)) &&
            c.getZExtValue() == addr)
          return true;
        continue;
      }
      if (Operation *d = cur.getDefiningOp())
        for (Value o : d->getOperands())
          work.push_back(o);
    }
    return false;
  }

  std::optional<ImportTarget> matchImportTarget(const LV &tgt) {
    if (tgt.kind != LV::Val || !tgt.v)
      return std::nullopt;
    // Constant address of an import thunk (PLT / jmp [iat]).
    if (auto c = constOf(tgt)) {
      uint64_t a = c->getZExtValue();
      auto it = image.importThunks().find(a);
      if (it != image.importThunks().end())
        return ImportTarget{tgt.v, it->second, a, {}};
      return std::nullopt;
    }
    // Load from an import pointer slot (IAT / GOT).
    auto matchDirectSlot = [&](Value v) -> std::optional<ImportTarget> {
      Value cur = v;
      if (auto ext = cur.getDefiningOp<arith::ExtUIOp>())
        cur = ext.getIn();
      if (auto ld = cur.getDefiningOp<mach::LoadOp>()) {
        APInt c;
        if (matchPattern(ld.getAddr(), m_ConstantInt(&c))) {
          uint64_t slot = c.getZExtValue();
          if (auto imp = image.importAt(slot))
            return ImportTarget{v, *imp, slot, {}};
        }
      }
      return std::nullopt;
    };
    if (auto imp = matchDirectSlot(tgt.v))
      return imp;

    // Under assumptions: import pointer + anti-breakpoint offset
    // (VMProtect checks `*(uint8_t*)import == 0xCC` and adds a small offset
    // to skip/corrupt the call if a software breakpoint is set on the API).
    if (assume) {
      if (auto add = tgt.v.getDefiningOp<arith::AddIOp>()) {
        Value base = add.getLhs(), off = add.getRhs();
        auto imp = matchDirectSlot(base);
        if (!imp) {
          std::swap(base, off);
          imp = matchDirectSlot(base);
        }
        if (imp) {
          if (auto tv = matchTwoValued(off, tgt.v.getLoc())) {
            if (tv->cTrue.isZero() || tv->cFalse.isZero()) {
              if (!tv->cond || exprReadsAddr(tv->cond, base)) {
                assumedNoBreakpoints.insert(imp->name);
                return imp;
              }
            }
          }
        }
      }
      // External thunk constant + anti-breakpoint offset folded into a
      // two-valued expression (e.g. `(*(uint8_t*)thunk == 0xCC) ? thunk+2 : thunk`).
      if (auto tv = matchTwoValued(tgt.v, tgt.v.getLoc());
          tv && tv->cTrue != tv->cFalse) {
        auto tryThunk = [&](const APInt &cand) -> std::optional<ImportTarget> {
          uint64_t a = cand.getZExtValue();
          auto it = image.importThunks().find(a);
          if (it == image.importThunks().end())
            return std::nullopt;
          if (!tv->cond || exprReadsConstAddr(tv->cond, a)) {
            assumedNoBreakpoints.insert(it->second);
            return ImportTarget{constant(cand, tgt.v.getLoc()), it->second, a, {}};
          }
          return std::nullopt;
        };
        if (auto imp = tryThunk(tv->cTrue))
          return imp;
        if (auto imp = tryThunk(tv->cFalse))
          return imp;
      }
    }
    return std::nullopt;
  }

  Value materializeStackAddr(int64_t off, int8_t scale, Location loc) {
    unsigned pw = arch->pointerBytes * 8;
    Value offC = constant(APInt(pw, uint64_t(off)), loc);
    if (scale == -1)
      return arith::SubIOp::create(b, loc, offC, entrySp);
    return off == 0 ? entrySp
                    : Value(arith::AddIOp::create(b, loc, entrySp, offC));
  }

  /// The bits of the stack address `scale * entry_sp + off`, to compute with
  /// when an operation does not yield a stack address again. Obfuscators mix
  /// them into opaque values in which they cancel out. They are built from a
  /// symbol of their own: an address computed from them may lie in the frame,
  /// which is tracked here and not in memory, so `usesStackBits` refuses it.
  Value stackBits(int64_t off, int8_t scale, Location loc) {
    unsigned pw = arch->pointerBytes * 8;
    if (!stackBitsSym) {
      OpBuilder::InsertionGuard g(b);
      b.setInsertionPointToStart(entrySp.getParentBlock());
      Value zero = arith::ConstantOp::create(
          b, loc, b.getIntegerAttr(b.getIntegerType(pw), 0));
      stackBitsSym = arith::AddIOp::create(b, loc, entrySp, zero);
    }
    if (!off && scale == 1)
      return stackBitsSym;
    Value offC = constant(APInt(pw, uint64_t(off)), loc);
    return scale == 1
               ? Value(arith::AddIOp::create(b, loc, stackBitsSym, offC))
               : Value(arith::SubIOp::create(b, loc, offC, stackBitsSym));
  }

  /// What the ABI says about the stack pointer at entry: `bias` modulo
  /// `align` (0: nothing).
  std::pair<unsigned, int64_t> entryAlignment() const {
    if (!opts.resolve.stack.entryAlign && arch->arch == common::Arch::X86_64)
      return {16, 8};
    return {opts.resolve.stack.entryAlign, opts.resolve.stack.entryBias};
  }

  /// `low` replaces the low bits of the stack address entry_sp + off: if it is
  /// these bits with some cleared that the alignment at entry fixes (`and dil,
  /// -16`), the offset of the address this gives.
  std::optional<int64_t> alignedPart(Value low, int64_t off) const {
    auto [align, bias] = entryAlignment();
    auto mask = low.getDefiningOp<arith::AndIOp>();
    APInt keep, k(arch->pointerBytes * 8, 0);
    if (!align || !mask || !matchPattern(mask.getRhs(), m_ConstantInt(&keep)))
      return std::nullopt;
    auto part = mask.getLhs().getDefiningOp<mach::SliceOp>();
    if (!part || part.getOffset() != 0)
      return std::nullopt;
    Value address = part.getInput();
    if (auto add = address.getDefiningOp<arith::AddIOp>();
        add && address != stackBitsSym) {
      if (!matchPattern(add.getRhs(), m_ConstantInt(&k)))
        return std::nullopt;
      address = add.getLhs();
    }
    if (!stackBitsSym || address != stackBitsSym ||
        k.trunc(keep.getBitWidth()) !=
            APInt(k.getBitWidth(), uint64_t(off)).trunc(keep.getBitWidth()))
      return std::nullopt;
    APInt cleared = ~keep;
    if (cleared.uge(align))
      return std::nullopt;
    return off - ((bias + off) & int64_t(cleared.getZExtValue()));
  }

  bool usesStackBits(Value root) const {
    if ((!stackBitsSym && stackArgs.empty()) || !root)
      return false;
    SmallVector<Value> work{root};
    DenseSet<Value> seen;
    while (!work.empty()) {
      Value cur = work.pop_back_val();
      if (cur == stackBitsSym || stackArgs.contains(cur))
        return true;
      if (!seen.insert(cur).second)
        continue;
      Operation *def = cur.getDefiningOp();
      // What memory holds does not come from them: such stores are refused.
      if (def && !isa<mach::LoadOp, mach::CallOp>(def))
        llvm::append_range(work, def->getOperands());
    }
    return false;
  }

  /// Flushes tracked non-RetAddr stack bytes at `off >= floor` into `token`
  /// via `mach.store` so an external call observes stack arguments and any
  /// local buffers whose address escaped. Sets `sawStackPtr` if a flushed
  /// stack slot holds a stack pointer.
  Value flushStackToMem(const Memory &m, int64_t floor, Value token,
                        Location loc, bool &sawStackPtr) {
    auto it = m.bytes.lower_bound(floor);
    while (it != m.bytes.end()) {
      int64_t off = it->first;
      const Byte &first = it->second;
      if (first.retAddr || (!first.v && !first.stackOff)) {
        ++it;
        continue;
      }
      // Contiguous whole stack pointer (Stack or StackSelect).
      if (first.stackOff && first.idx == 0) {
        unsigned pw = arch->pointerBytes;
        bool whole = true;
        auto probe = it;
        for (unsigned k = 0; k < pw; ++k) {
          if (probe == m.bytes.end() || probe->first != off + int64_t(k) ||
              probe->second.stackOff != first.stackOff ||
              probe->second.stackOff2 != first.stackOff2 ||
              probe->second.stackScale != first.stackScale ||
              probe->second.v != first.v || probe->second.idx != k) {
            whole = false;
            break;
          }
          ++probe;
        }
        if (whole) {
          sawStackPtr = true;
          Value ptrVal;
          if (first.stackScale == 2 && first.v && !containsUntracked(first.v)) {
            Value tAddr = materializeStackAddr(*first.stackOff, 1, loc);
            Value fAddr = materializeStackAddr(first.stackOff2, 1, loc);
            ptrVal = arith::SelectOp::create(b, loc, first.v, tAddr, fAddr);
          } else {
            ptrVal = materializeStackAddr(*first.stackOff, first.stackScale, loc);
          }
          Value addr = materializeStackAddr(off, 1, loc);
          token = mach::StoreOp::create(b, loc, token.getType(), ptrVal, token,
                                        addr);
          it = probe;
          continue;
        }
      }
      if (first.v && !first.stackOff && usesStackBits(first.v))
        sawStackPtr = true;
      // Contiguous whole SSA value.
      if (first.v && !first.stackOff && !containsUntracked(first.v) &&
          first.idx == 0) {
        unsigned bw = first.v.getType().getIntOrFloatBitWidth();
        if (bw % 8 == 0) {
          unsigned nb = bw / 8;
          bool whole = true;
          auto probe = it;
          for (unsigned k = 0; k < nb; ++k) {
            if (probe == m.bytes.end() || probe->first != off + int64_t(k) ||
                probe->second.stackOff || probe->second.retAddr ||
                probe->second.v != first.v || probe->second.idx != k) {
              whole = false;
              break;
            }
            ++probe;
          }
          if (whole) {
            Value addr = materializeStackAddr(off, 1, loc);
            token = mach::StoreOp::create(b, loc, token.getType(), first.v,
                                          token, addr);
            it = probe;
            continue;
          }
        }
      }
      // Single byte fallback (skip partial stack pointers or untracked values).
      if (first.v && !first.stackOff && !containsUntracked(first.v)) {
        Value bv = extractByteVal(first, loc);
        Value addr = materializeStackAddr(off, 1, loc);
        token = mach::StoreOp::create(b, loc, token.getType(), bv, token, addr);
      }
      ++it;
    }
    return token;
  }

  /// Emit an external import call and compute the post-call machine state
  /// under the active calling convention.
  std::optional<SmallVector<LV>>
  emitExternalCall(Location loc, const ImportTarget &imp,
                   ArrayRef<LV> stateVals, TypeRange resultTypes) {
    if (diamondDepth > 0)
      return std::nullopt;
    if (stateVals.size() != arch->numValues)
      return failAt("an external call with unexpected state shape", loc);
    LV spLV = stateVals[arch->spIdx];
    LV memLV = stateVals[arch->memIdx];
    if (spLV.kind != LV::Stack)
      return failAt("an external call with untracked stack pointer", loc);
    if (memLV.kind != LV::Mem)
      return failAt("an external call with untracked memory state", loc);

    unsigned pops = 0;
    if (arch->arch == common::Arch::X86_32)
      pops = x86::importPops(imp.name);
    int64_t afterSp = spLV.off + int64_t(arch->callPushBytes) + int64_t(pops);

    auto ci = common::conventionInfo(effectiveConvention());
    bool stackEscapesNow = memLV.mem->stackEscaped && !imp.summary.pure;
    for (unsigned i = 0; i < stateVals.size(); ++i) {
      if (ci.arguments[i] && !imp.summary.pure &&
          (stateVals[i].kind == LV::Stack ||
           stateVals[i].kind == LV::StackSelect))
        stackEscapesNow = true;
    }

    // Flush caller's frame bytes at `off >= afterSp` (stack arguments and any
    // local buffers passed by pointer) to memory before the call.
    bool sawStackPtrOnStack = false;
    Value memToken = memLV.mem->token;
    if (!imp.summary.pure)
      memToken = flushStackToMem(*memLV.mem, afterSp, memToken, loc,
                                 sawStackPtrOnStack);
    if (sawStackPtrOnStack)
      stackEscapesNow = true;

    SmallVector<Value> callArgs;
    callArgs.reserve(stateVals.size());
    for (unsigned i = 0; i < stateVals.size(); ++i) {
      const LV &lv = stateVals[i];
      if (i == arch->spIdx) {
        callArgs.push_back(materializeStackAddr(lv.off, lv.scale, loc));
      } else if (i == arch->memIdx) {
        callArgs.push_back(memToken);
      } else if (imp.summary.unread.count(i)) {
        callArgs.push_back(mach::UndefOp::create(b, loc, resultTypes[i]));
      } else if (lv.kind == LV::Val && !containsUntracked(lv.v) &&
                 !(ci.arguments[i] && !imp.summary.pure && usesStackBits(lv.v))) {
        callArgs.push_back(lv.v);
      } else if (lv.kind == LV::Stack && lv.scale == 1) {
        if (ci.arguments[i])
          callArgs.push_back(materializeStackAddr(lv.off, lv.scale, loc));
        else
          callArgs.push_back(mach::UndefOp::create(b, loc, resultTypes[i]));
      } else if (lv.kind == LV::StackSelect && lv.v &&
                 !containsUntracked(lv.v)) {
        if (ci.arguments[i]) {
          Value tAddr = materializeStackAddr(lv.off, 1, loc);
          Value fAddr = materializeStackAddr(lv.off2, 1, loc);
          callArgs.push_back(
              arith::SelectOp::create(b, loc, lv.v, tAddr, fAddr));
        } else {
          callArgs.push_back(mach::UndefOp::create(b, loc, resultTypes[i]));
        }
      } else {
        // Untracked or RetAddr in a non-argument register (or dead flags).
        if (ci.arguments[i])
          return failAt(
              llvm::formatv(
                  "an untracked argument ({0}) passed to external call {1}",
                  arch->valueName(i), imp.name)
                  .str(),
              loc);
        callArgs.push_back(mach::UndefOp::create(b, loc, resultTypes[i]));
      }
    }

    auto call = mach::CallOp::create(b, loc, resultTypes, imp.targetVal,
                                     callArgs);
    if (pops)
      call->setAttr("kraftwerk.pops", b.getI64IntegerAttr(pops));

    auto nextMem = std::make_shared<Memory>(*memLV.mem);
    nextMem->token = call.getResult(arch->memIdx);
    if (!imp.summary.pure) {
      nextMem->globals.clear();
      nextMem->externalCall = true;
    }
    if (stackEscapesNow) {
      nextMem->stackEscaped = true;
      nextMem->escapedFloor = std::min(nextMem->escapedFloor, afterSp);
    }
    // Drop stack bytes below the returned stack pointer (callee's frame and
    // the popped return address). If a stack pointer escaped into the call,
    // also invalidate all non-RetAddr stack bytes at or above `afterSp` so
    // subsequent reads load the post-call values from `nextMem->token`.
    for (auto it = nextMem->bytes.begin(); it != nextMem->bytes.end();) {
      if (it->first < afterSp || (stackEscapesNow && !it->second.retAddr))
        it = nextMem->bytes.erase(it);
      else
        ++it;
    }

    SmallVector<LV> out(stateVals.size());
    for (unsigned i = 0; i < stateVals.size(); ++i) {
      if (i == arch->spIdx) {
        out[i] = LV::stack(afterSp);
      } else if (i == arch->memIdx) {
        out[i] = LV::memory(nextMem);
      } else if (ci.calleeSaved[i] || (imp.summary.preserved.count(i) &&
                                       stateVals[i].kind != LV::None)) {
        out[i] = stateVals[i];
      } else {
        out[i] = LV::val(call.getResult(i));
      }
    }
    return out;
  }

  /// Whether the code before `at` looks like a call that returns there.
  bool followsCall(uint64_t at) const {
    for (unsigned n : {5u, 2u, 3u, 4u, 6u, 7u}) {
      ArrayRef<uint8_t> code = image.mappedBytes(at - n, 2);
      if (code.size() == 2 &&
          (n == 5 ? code[0] == 0xe8
                  : code[0] == 0xff && (code[1] >> 3 & 7) == 2))
        return true;
    }
    return false;
  }

  /// Handles `mach.jump_indirect` (including `ret` lifted with retProbes).
  /// Updates `env` and `blk` on Continue, or `stateVals` on Returned.
  JumpOutcome handleIndirectJump(Location loc, bool isRet, const LV &tgt,
                                 SmallVector<LV> &stateVals, Frame &frame,
                                 DenseMap<Value, LV> &env, Block *&blk) {
    // 1. Caller's original return address -> real function return.
    if (tgt.kind == LV::RetAddr) {
      if (frame.entered)
        emitVMExit(loc, frame);
      return JumpOutcome::Returned;
    }

    // 2. Jump / VM-exit-ret into an external import (IAT slot or thunk) or a
    // known local function start (e.g. a non-virtualized .pdata helper called
    // via VMExit).
    auto callTarget = matchImportTarget(tgt);
    if (!callTarget && isRet && (frame.entered || stats.interpreters > 0)) {
      if (auto c = constOf(tgt)) {
        uint64_t dst = c->getZExtValue();
        const auto &funcs = image.functions();
        // With a return address on the stack: handlers may be listed as
        // functions, too (those the protector wrote unwind data for).
        auto returns = [&] {
          const LV &sp = stateVals[arch->spIdx], &m = stateVals[arch->memIdx];
          if (sp.kind != LV::Stack || m.kind != LV::Mem)
            return false;
          auto to = readStack(*m.mem, sp.off, arch->pointerBytes,
                              b.getIntegerType(arch->pointerBytes * 8), loc,
                              nullptr);
          auto pc = to ? constOf(*to) : std::nullopt;
          return to && (to->kind == LV::RetAddr ||
                        (pc && image.isExecutable(pc->getZExtValue())));
        };
        if (dst != rootEntry && image.isExecutable(dst) &&
            std::binary_search(funcs.begin(), funcs.end(), dst) && returns()) {
          std::string name =
              image.symbolAt(dst).value_or(
                  llvm::formatv("sub_{0:x-}", dst).str());
          callTarget = ImportTarget{tgt.v, std::move(name), dst, {}};
        }
      }
    }
    if (callTarget && getenv("KRAFTWERK_VM_TRACE"))
      llvm::errs() << "vm-extern " << callTarget->name << "\n";
    if (forcedCall)
      callTarget = std::exchange(forcedCall, std::nullopt);
    if (callTarget) {
      if (frame.entered)
        emitVMExit(loc, frame);
      LV spLV = stateVals[arch->spIdx];
      LV memLV = stateVals[arch->memIdx];
      if (spLV.kind != LV::Stack || memLV.kind != LV::Mem) {
        failAt("an external call via indirect jump with untracked stack", loc);
        return JumpOutcome::Failed;
      }
      // Read the continuation return address sitting at [rsp] (pushed before
      // entering the callee, just as x86 `call` pushes its return address).
      auto contAddr = readStack(
          *memLV.mem, spLV.off, arch->pointerBytes,
          b.getIntegerType(arch->pointerBytes * 8), loc, nullptr);
      if (!contAddr)
        return JumpOutcome::Failed;

      SmallVector<Type> stateTypes = arch->types(b.getContext());
      auto after = emitExternalCall(loc, *callTarget, stateVals, stateTypes);
      if (!after)
        return JumpOutcome::Failed;
      stateVals = std::move(*after);

      // Tail-call to import: continuation is caller's return address.
      if (contAddr->kind == LV::RetAddr)
        return JumpOutcome::Returned;

      auto contPc = constOf(*contAddr);
      if (!contPc || !image.isExecutable(contPc->getZExtValue())) {
        blame(*contAddr);
        failAt("an external call returned to an unknown address", loc);
        return JumpOutcome::Failed;
      }
      uint64_t nextPc = contPc->getZExtValue();
      auto frag = liftFragment(nextPc);
      if (!frag) {
        failAt(llvm::formatv("cannot lift continuation at {0:x}", nextPc).str(),
               loc);
        return JumpOutcome::Failed;
      }
      // Reset frame entry for any subsequent VM entry after the API call.
      frame.entry = nextPc;
      env.clear();
      blk = &frag->front();
      for (auto [arg, lv] : llvm::zip(blk->getArguments(), stateVals))
        env[arg] = lv;
      return JumpOutcome::Continue;
    }

    // 3. Constant executable address -> threaded handler dispatch or push/ret.
    if (auto c = constOf(tgt)) {
      uint64_t dst = c->getZExtValue();
      if (!isRet && addrOf(loc) && *addrOf(loc) == dst) {
        failAt(llvm::formatv("an unsupported instruction at {0:x}", dst).str(),
               loc);
        return JumpOutcome::Failed;
      }
      if (!image.isExecutable(dst)) {
        failAt(llvm::formatv("an indirect jump to non-executable {0:x}", dst)
                   .str(),
               loc);
        return JumpOutcome::Failed;
      }
      // `push handler; ret` dispatches, too.
      if (lastFetch && (!isRet || !followsCall(dst)))
        noteDispatch(loc, *c, frame);
      else if (isRet && frame.entered && !flat)
        emitVMExit(loc, frame);
      auto frag = liftFragment(dst);
      if (!frag) {
        failAt(llvm::formatv("cannot lift indirect target {0:x}", dst).str(),
               loc);
        return JumpOutcome::Failed;
      }
      env.clear();
      blk = &frag->front();
      for (auto [arg, lv] : llvm::zip(blk->getArguments(), stateVals))
        env[arg] = lv;
      return JumpOutcome::Continue;
    }

    traceValue("jump target", tgt);
    blame(tgt);
    failAt("an unresolved indirect jump", loc);
    return JumpOutcome::Failed;
  }

  static bool sameValue(Value a, Value b, unsigned depth = 0) {
    if (a == b)
      return true;
    if (!a || !b || a.getType() != b.getType())
      return false;
    APInt ka, kb;
    if (matchPattern(a, m_ConstantInt(&ka)) &&
        matchPattern(b, m_ConstantInt(&kb)))
      return ka == kb;
    if (depth >= 16)
      return false;
    auto ra = dyn_cast<OpResult>(a), rb = dyn_cast<OpResult>(b);
    if (!ra || !rb || ra.getResultNumber() != rb.getResultNumber())
      return false;
    Operation *oa = ra.getOwner(), *ob = rb.getOwner();
    if (oa->getName() != ob->getName() ||
        oa->getNumOperands() != ob->getNumOperands() ||
        oa->getAttrDictionary() != ob->getAttrDictionary() ||
        (!isMemoryEffectFree(oa) && !isa<mach::LoadOp>(oa)))
      return false;
    for (unsigned i = 0; i < oa->getNumOperands(); ++i)
      if (!sameValue(oa->getOperand(i), ob->getOperand(i), depth + 1))
        return false;
    return true;
  }

  static bool equalByte(const Byte &a, const Byte &b) {
    if (a.retAddr != b.retAddr || a.stackOff != b.stackOff ||
        a.stackOff2 != b.stackOff2 || a.stackScale != b.stackScale)
      return false;
    if (a.stackScale == 2)
      return a.idx == b.idx && sameValue(a.v, b.v);
    if (a.retAddr || a.stackOff)
      return a.idx == b.idx;
    if (!a.v && !b.v)
      return true;
    if (!a.v || !b.v)
      return false;
    if (a.idx == b.idx && sameValue(a.v, b.v))
      return true;
    APInt ka, kb;
    if (matchPattern(a.v, m_ConstantInt(&ka)) &&
        matchPattern(b.v, m_ConstantInt(&kb)))
      return ka.extractBits(8, a.idx * 8) == kb.extractBits(8, b.idx * 8);
    return false;
  }

  // --- Virtual loops (LoopPlan) ------------------------------------------

  struct Header {
    struct Arg {
      enum Kind { Token, Reg, Bytes } kind;
      int64_t at = 0;     // register, or first stack byte
      unsigned bytes = 0; // Bytes: how many
    };
    LoopPlan::Key base; // the key without control values
    Block *block = nullptr;
    SmallVector<LV> state; // in the block, arguments in place
    SmallVector<Arg> args;
    SmallVector<SmallVector<Value>> incoming; // for each way in
  };
  std::map<LoopPlan::Key, Header> headers;
  std::set<LoopPlan::Key> visited;
  std::map<std::pair<Block *, uint64_t>, std::set<LoopPlan::Key>> stackLayouts;
  bool sawEntry = false;
  std::optional<ImportTarget> forcedCall; // for handleIndirectJump
  std::set<std::string> assumedCalls;

  /// What can be handed on as a block argument: values, and stack addresses
  /// as numbers (an address again only where all ways in agree on it).
  bool passable(const LV &lv) const {
    return lv.kind == LV::Stack ||
           ((lv.kind == LV::Val || lv.kind == LV::StackSelect) && lv.v &&
            !containsUntracked(lv.v));
  }
  bool passable(const Byte &byte) const {
    if (byte.stackOff)
      return byte.stackScale != 2;
    return byte.v && !byte.retAddr && !containsUntracked(byte.v);
  }
  Value passed(const LV &lv, Location loc) {
    if (lv.kind == LV::Stack)
      return stackBits(lv.off, lv.scale, loc);
    if (lv.kind == LV::StackSelect)
      return arith::SelectOp::create(b, loc, lv.v, stackBits(lv.off, 1, loc),
                                     stackBits(lv.off2, 1, loc));
    return lv.v;
  }
  /// Stack bytes no store wrote that are still memory's (the caller's frame).
  bool inMemory(const Memory &m, int64_t off) const {
    return off >= int64_t(arch->pointerBytes) ||
           (m.stackEscaped && off >= m.escapedFloor);
  }

  LoopPlan::Key pointKey(ArrayRef<LV> state, Block *blk, const Frame &frame,
                         LoopPlan::Key &base) const {
    base = {uint64_t(reinterpret_cast<uintptr_t>(blk)), lastData,
            uint64_t(frame.entered)};
    for (auto [i, lv] : llvm::enumerate(state))
      if (lv.kind == LV::Stack) {
        base.push_back(i);
        base.push_back(uint64_t(lv.off) * 2 + (lv.scale < 0));
      }
    LoopPlan::Key key = base;
    auto it = plan->control.find(base);
    if (it == plan->control.end())
      return key;
    auto add = [&](uint64_t slot, std::optional<uint64_t> value) {
      key.push_back(slot);
      key.push_back(value.has_value());
      key.push_back(value.value_or(0));
    };
    for (unsigned r : it->second.regs) {
      auto c = constOf(state[r]);
      add(r, c ? std::optional<uint64_t>(c->getLimitedValue()) : std::nullopt);
    }
    const Memory &m = *state[arch->memIdx].mem;
    for (int64_t off : it->second.bytes) {
      std::optional<uint64_t> value;
      APInt k;
      if (auto b2 = m.bytes.find(off);
          b2 != m.bytes.end() && b2->second.v && !b2->second.stackOff &&
          matchPattern(b2->second.v, m_ConstantInt(&k)))
        value = k.extractBitsAsZExtValue(8, b2->second.idx * 8);
      add(uint64_t(off), value);
    }
    return key;
  }

  /// At the start `blk` of code a jump went to: merges with an earlier
  /// arrival at the same program point. False: this path ends here.
  bool enterPoint(func::FuncOp out, Block *&blk, DenseMap<Value, LV> &env,
                  Frame &frame) {
    SmallVector<LV> state;
    for (Value a : blk->getArguments())
      state.push_back(env.lookup(a));
    if (state.size() <= arch->memIdx || state[arch->memIdx].kind != LV::Mem ||
        state[arch->spIdx].kind != LV::Stack)
      return true;
    Location loc = blk->getParentOp()->getLoc();
    // In a virtual machine: some bytecode was read.
    const bool isVirtual = lastData != 0;
    if (isVirtual) {
      if (!std::exchange(sawEntry, true)) {
        auto m = std::make_shared<Memory>(*state[arch->memIdx].mem);
        for (unsigned r : plan->ownLoss.regs)
          state[r] = LV();
        for (int64_t off : plan->ownLoss.bytes)
          m->bytes[off] = Byte{};
        state[arch->memIdx] = LV::memory(m);
        for (auto [a, lv] : llvm::zip(blk->getArguments(), state))
          env[a] = lv;
        plan->own = describeEntry(state, blk);
        if (plan->probe)
          return failAt("the first virtual instruction", loc), false;
      } else if (plan->own && plan->own->block == blk &&
                 plan->own->data == lastData) {
        return virtualCall(*plan->own, plan->ownLoss, nullptr, state, blk, env,
                           frame, loc);
      }
      for (LoopPlan::Callee &c : plan->callees)
        if (c.entry.block == blk && c.entry.data == lastData)
          return virtualCall(c.entry, c.loss, &c, state, blk, env, frame, loc);
    }
    LoopPlan::Key base, key = pointKey(state, blk, frame, base);
    if (isVirtual) {
      constexpr unsigned kMaxDepths = 8;
      auto &depths = stackLayouts[{blk, lastData}];
      depths.insert(LoopPlan::Key(base.begin() + 3, base.end()));
      if (depths.size() > kMaxDepths) {
        // Its entry point is among what each activation went through.
        for (auto &[point, layouts] : stackLayouts)
          if (layouts.size() >= kMaxDepths / 2)
            plan->recursive.insert(point);
        return failAt("virtual code that runs ever deeper in the stack", loc), false;
      }
    }
    auto slots = plan->headers.find(key);
    if (slots == plan->headers.end()) {
      if (visited.insert(key).second)
        return true;
      plan->headers[key];
      plan->dirty = true;
      return false;
    }
    auto it = headers.find(key);
    if (it == headers.end()) {
      Header &h = headers[key];
      h.base = base;
      openHeader(out, h, slots->second, std::move(state), loc);
      for (auto [a, lv] : llvm::zip(blk->getArguments(), h.state))
        env[a] = lv;
      return true;
    }
    if (!joinHeader(out, it->second, slots->second, state, loc))
      plan->dirty = true;
    return false;
  }

  static constexpr unsigned kMaxRegBytes = 64;
  /// What is known of the header arguments' bits, on all ways in.
  DenseMap<Value, llvm::KnownBits> argKnown;

  /// `arg` gets `in` on the way that opened its header: the bits known there
  /// count as known until another way in has others.
  void keepKnown(Value arg, Value in, const LoopPlan::Slots &slots, bool reg,
                 int64_t at) {
    if (!isa<IntegerType>(in.getType()))
      return;
    llvm::KnownBits known = knownBits(in);
    for (unsigned bit = 0; bit < known.getBitWidth(); ++bit) {
      auto it = slots.open.find({reg, at + bit / 8});
      if (it != slots.open.end() && it->second.bits >> (bit % 8) & 1) {
        known.Zero.clearBit(bit);
        known.One.clearBit(bit);
      }
    }
    if (!known.isUnknown())
      argKnown[arg] = known;
  }

  /// Whether `in` is `arg` with something added to or subtracted from it, or
  /// from a part of it.
  static bool counts(Value in, Value arg) {
    SmallVector<std::pair<Value, bool>> work{{in, false}};
    for (unsigned i = 0; i < work.size() && i < 64; ++i) {
      auto [v, added] = work[i];
      if (v == arg && added)
        return true;
      Operation *def = v.getDefiningOp();
      const bool adds = isa_and_nonnull<arith::AddIOp, arith::SubIOp>(def);
      if (adds || isa_and_nonnull<arith::ExtUIOp, arith::ExtSIOp,
                                  arith::TruncIOp, mach::SliceOp,
                                  mach::ConcatOp, mach::InsertOp>(def))
        for (Value o : def->getOperands())
          work.push_back({o, added || adds});
    }
    return false;
  }

  /// Whether `in` has the bits that count as known of `arg`; else notes which
  /// do not.
  bool agrees(Value arg, Value in, LoopPlan::Slots &slots, bool reg,
              int64_t at) {
    auto it = argKnown.find(arg);
    if (it == argKnown.end())
      return true;
    const llvm::KnownBits &there = it->second;
    llvm::KnownBits here = knownBits(in);
    APInt differ = (there.Zero & ~here.Zero) | (there.One & ~here.One);
    if (differ.isZero())
      return true;
    // Give up on what counts, and on what is different in every round.
    bool all = counts(in, arg);
    for (unsigned i = 0; i * 8 < differ.getBitWidth(); ++i)
      if (differ.extractBitsAsZExtValue(
              std::min(8u, differ.getBitWidth() - i * 8), i * 8))
        all |= ++slots.open[{reg, at + i}].times > 4;
    for (unsigned i = 0; i * 8 < differ.getBitWidth(); ++i) {
      unsigned n = std::min(8u, differ.getBitWidth() - i * 8);
      LoopPlan::Slots::Open &open = slots.open[{reg, at + i}];
      open.bits |= uint8_t(differ.extractBitsAsZExtValue(n, i * 8));
      if (all)
        open.bits = 0xff;
    }
    return false;
  }

  void openHeader(func::FuncOp out, Header &h, LoopPlan::Slots &slots,
                  SmallVector<LV> state, Location loc) {
    auto m = std::make_shared<Memory>(*state[arch->memIdx].mem);
    SmallVector<Value> values;
    h.block = out.addBlock();
    auto addArg = [&](typename Header::Arg::Kind kind, int64_t at,
                      unsigned bytes, Value v) -> Value {
      h.args.push_back({kind, at, bytes});
      values.push_back(v);
      return h.block->addArgument(v.getType(), loc);
    };
    // The stack bytes, as wide as they come.
    auto passBytes = [&](int64_t at, unsigned n) {
      for (unsigned i = 0; i < n; ++i)
        if (!slots.bytes.count(at + i))
          return false;
      auto v = readStack(*state[arch->memIdx].mem, at, n,
                         b.getIntegerType(n * 8), loc, nullptr);
      if (!v || !passable(*v))
        return false;
      Value in = passed(*v, loc);
      bool address = usesStackBits(in);
      for (unsigned i = 0; i < n; ++i)
        address |= slots.addressBytes.count(at + i) != 0;
      Value arg = addArg(Header::Arg::Bytes, at, n, in);
      if (address)
        stackArgs.insert(arg);
      keepKnown(arg, in, slots, /*reg=*/false, at);
      for (unsigned i = 0; i < n; ++i)
        m->bytes[at + i] = Byte{arg, std::nullopt, 0, 0, i, false};
      return true;
    };
    for (int64_t off : std::set<int64_t>(slots.bytes)) {
      if (!h.args.empty() && h.args.back().kind == Header::Arg::Bytes &&
          off < h.args.back().at + int64_t(h.args.back().bytes))
        continue;
      bool passed = false;
      for (unsigned n : {8u, 4u, 2u, 1u})
        if (off % n == 0 && passBytes(off, n)) {
          passed = true;
          break;
        }
      if (!passed) {
        slots.bytes.erase(off);
        slots.lostBytes.insert(off);
      }
    }
    for (int64_t off : slots.lostBytes)
      m->bytes[off] = Byte{};
    for (unsigned r : std::set<unsigned>(slots.regs)) {
      if (passable(state[r])) {
        Value in = passed(state[r], loc);
        bool address = usesStackBits(in) || slots.addressRegs.count(r);
        Value arg = addArg(Header::Arg::Reg, r, 0, in);
        if (address)
          stackArgs.insert(arg);
        keepKnown(arg, in, slots, /*reg=*/true, int64_t(r) * kMaxRegBytes);
        state[r] = LV::val(arg);
      } else {
        slots.regs.erase(r);
        slots.lostRegs.insert(r);
      }
    }
    for (unsigned r : slots.lostRegs)
      state[r] = LV();
    m->token = addArg(Header::Arg::Token, 0, 0, m->token);
    for (uint64_t at : slots.globals)
      m->globals.erase(at);
    m->unknownStore |= slots.unknownStore || !slots.globals.empty();
    m->externalCall |= slots.externalCall;
    m->stackEscaped |= slots.stackEscaped;
    m->escapedFloor = std::min(m->escapedFloor, slots.escapedFloor);

    cf::BranchOp::create(b, loc, h.block, values);
    h.incoming.push_back(values);
    b.setInsertionPointToEnd(h.block);
    // Constants anew, so that they are there whichever way in is taken.
    DenseMap<Attribute, Value> constants;
    auto here = [&](Value &v) {
      APInt k;
      if (!v || !matchPattern(v, m_ConstantInt(&k)))
        return;
      Value &c = constants[b.getIntegerAttr(v.getType(), k)];
      if (!c)
        c = constant(k, loc);
      v = c;
    };
    for (LV &lv : state)
      if (lv.kind == LV::Val)
        here(lv.v);
    for (auto *bytes : {&m->bytes})
      for (auto &[at, byte] : *bytes)
        here(byte.v);
    for (auto &[at, byte] : m->globals)
      here(byte.v);
    state[arch->memIdx] = LV::memory(m);
    h.state = std::move(state);
  }

  /// Another way into a header: a branch to it if the state there covers
  /// `state`; else notes what differs and returns false.
  bool joinHeader(func::FuncOp out, Header &h, LoopPlan::Slots &slots,
                  ArrayRef<LV> state, Location loc) {
    Block *from = b.getInsertionBlock();
    DominanceInfo dom(out);
    auto there = [&](Value v) {
      return !v || v.getParentBlock() == h.block ||
             dom.dominates(v.getParentBlock(), from);
    };
    const Memory &hm = *h.state[arch->memIdx].mem;
    const Memory &m = *state[arch->memIdx].mem;
    bool covered = true;
    SmallVector<Value> values;
    std::set<unsigned> regArgs;
    std::set<int64_t> byteArgs;
    for (auto [i, arg] : llvm::enumerate(h.args)) {
      // Bits of a stack address where none were expected.
      auto newAddress = [&, at = i](Value v) {
        return usesStackBits(v) &&
               !stackArgs.contains(h.block->getArgument(unsigned(at)));
      };
      if (arg.kind == Header::Arg::Token) {
        values.push_back(m.token);
      } else if (arg.kind == Header::Arg::Reg) {
        regArgs.insert(unsigned(arg.at));
        if (passable(state[arg.at])) {
          values.push_back(passed(state[arg.at], loc));
          if (newAddress(values.back())) {
            slots.addressRegs.insert(unsigned(arg.at));
            covered = false;
          }
          covered &= agrees(h.block->getArgument(unsigned(i)), values.back(),
                            slots, /*reg=*/true, arg.at * kMaxRegBytes);
        } else {
          slots.regs.erase(unsigned(arg.at));
          slots.lostRegs.insert(unsigned(arg.at));
          covered = false;
        }
      } else {
        for (unsigned i = 0; i < arg.bytes; ++i)
          byteArgs.insert(arg.at + i);
        auto v = readStack(m, arg.at, arg.bytes,
                           b.getIntegerType(arg.bytes * 8), loc, nullptr);
        if (v && passable(*v)) {
          values.push_back(passed(*v, loc));
          if (newAddress(values.back())) {
            for (unsigned i = 0; i < arg.bytes; ++i)
              slots.addressBytes.insert(arg.at + i);
            covered = false;
          }
          covered &= agrees(h.block->getArgument(unsigned(i)), values.back(),
                            slots, /*reg=*/false, arg.at);
          continue;
        }
        covered = false;
        for (unsigned i = 0; i < arg.bytes; ++i) {
          auto it = m.bytes.find(arg.at + i);
          if (it == m.bytes.end() ? readable(m, arg.at + i)
                                  : passable(it->second))
            continue;
          slots.bytes.erase(arg.at + i);
          slots.lostBytes.insert(arg.at + i);
        }
      }
    }
    for (unsigned r = 0; r < state.size(); ++r) {
      if (r == arch->memIdx || regArgs.count(r) ||
          h.state[r].kind == LV::None)
        continue;
      if (equalLV(h.state[r], state[r]) && there(h.state[r].v))
        continue;
      covered = false;
      (passable(h.state[r]) && passable(state[r]) ? slots.regs
                                                  : slots.lostRegs)
          .insert(r);
    }
    std::set<int64_t> offsets;
    for (auto &[off, byte] : hm.bytes)
      offsets.insert(off);
    for (auto &[off, byte] : m.bytes)
      offsets.insert(off);
    for (int64_t off : offsets) {
      if (byteArgs.count(off))
        continue;
      auto hi = hm.bytes.find(off), ni = m.bytes.find(off);
      bool hasH = hi != hm.bytes.end(), hasN = ni != m.bytes.end();
      // Untracked in the header anyway.
      if (hasH ? !hi->second.v && !hi->second.stackOff && !hi->second.retAddr
               : !readable(hm, off))
        continue;
      if (hasH && hasN && equalByte(hi->second, ni->second) &&
          there(hi->second.v))
        continue;
      covered = false;
      bool pass = (hasH ? passable(hi->second) : readable(hm, off)) &&
                  (hasN ? passable(ni->second) : readable(m, off));
      (pass ? slots.bytes : slots.lostBytes).insert(off);
    }
    for (auto &[at, byte] : hm.globals) {
      auto it = m.globals.find(at);
      if (it != m.globals.end() && equalByte(byte, it->second) &&
          there(byte.v))
        continue;
      covered = false;
      slots.globals.insert(at);
    }
    bool moreStored = llvm::any_of(
        m.globals, [&](auto &e) { return !hm.globals.count(e.first); });
    if ((m.unknownStore || moreStored) && !hm.unknownStore)
      covered = false, slots.unknownStore = true;
    if (m.externalCall && !hm.externalCall)
      covered = false, slots.externalCall = true;
    if (m.stackEscaped && !hm.stackEscaped)
      covered = false, slots.stackEscaped = true;
    if (m.escapedFloor < hm.escapedFloor)
      covered = false, slots.escapedFloor = m.escapedFloor;
    if (!covered)
      return false;
    cf::BranchOp::create(b, loc, h.block, values);
    h.incoming.push_back(values);
    return true;
  }

  /// The state at the first virtual instruction, as EntryPoint has it.
  EntryPoint describeEntry(ArrayRef<LV> state, Block *blk) {
    using Slot = EntryPoint::Slot;
    Block *entry = entrySp.getParentBlock();
    auto input = [&](Value v) -> std::optional<unsigned> {
      auto arg = dyn_cast<BlockArgument>(v);
      if (!arg || arg.getOwner() != entry)
        return std::nullopt;
      return arg.getArgNumber();
    };
    EntryPoint e;
    e.function = rootEntry;
    e.block = blk;
    e.data = lastData;
    for (const LV &lv : state) {
      Slot slot;
      APInt k;
      if (lv.kind == LV::Stack) {
        slot.kind = Slot::Stack;
        slot.at = lv.off;
        slot.scale = lv.scale;
      } else if (lv.kind == LV::Val && matchPattern(lv.v, m_ConstantInt(&k))) {
        slot.kind = Slot::Const;
        slot.value = k;
      } else if (lv.kind == LV::Val && input(lv.v)) {
        slot.kind = Slot::Arg;
        slot.arg = *input(lv.v);
      } else if (lv.kind != LV::None && lv.kind != LV::Mem) {
        slot.kind = Slot::Opaque;
      }
      e.regs.push_back(slot);
    }
    for (auto &[off, byte] : state[arch->memIdx].mem->bytes) {
      Slot slot;
      APInt k;
      slot.idx = byte.idx;
      if (byte.retAddr) {
        slot.kind = Slot::Ret;
      } else if (byte.stackOff) {
        slot.kind = byte.stackScale == 2 ? Slot::Opaque : Slot::Stack;
        slot.at = *byte.stackOff;
        slot.scale = byte.stackScale;
      } else if (!byte.v) {
        slot.kind = Slot::Any;
      } else if (matchPattern(byte.v, m_ConstantInt(&k))) {
        slot.kind = Slot::Const;
        slot.value = k.extractBits(8, byte.idx * 8);
      } else if (auto arg = input(byte.v)) {
        slot.kind = Slot::Arg;
        slot.arg = *arg;
      } else {
        slot.kind = Slot::Bits;
        for (unsigned i = 0; i < 8 && slot.kind == Slot::Bits; ++i) {
          BitInfo bit = extractBit(byte.v, byte.idx * 8 + i);
          if (bit.known)
            slot.bits.push_back(*bit.known ? -2 : -1);
          else if (bit.sym && !bit.inverted && input(bit.sym))
            slot.bits.push_back(int(*input(bit.sym)));
          else
            slot.kind = Slot::Opaque;
        }
      }
      e.bytes[off] = slot;
    }
    return e;
  }

  /// `state` is at the first virtual instruction of `e.function` again: emits
  /// a call of it with the inputs for which its state there is this one, and
  /// goes on at the return address. False: the path ends here (or `failure`).
  bool virtualCall(const EntryPoint &e, EntryLoss &loss, LoopPlan::Callee *callee,
                   ArrayRef<LV> state, Block *&blk, DenseMap<Value, LV> &env,
                   Frame &frame, Location loc) {
    using Slot = EntryPoint::Slot;
    const Memory &m = *state[arch->memIdx].mem;
    const unsigned pw = arch->pointerBytes;
    Type word = b.getIntegerType(pw * 8);
    // How much deeper: the stack pointer that has a return address on top.
    std::optional<int64_t> deeper;
    int64_t top = 0;
    std::set<int64_t> moved;
    for (auto [r, slot] : llvm::enumerate(e.regs)) {
      if (slot.kind != Slot::Stack || state[r].kind != LV::Stack ||
          slot.scale != 1 || state[r].scale != 1)
        continue;
      int64_t d = state[r].off - slot.at;
      moved.insert(d);
      if (deeper || (!callee && d == 0))
        continue;
      auto ret = readStack(m, d, pw, word, loc, nullptr);
      if (!ret)
        continue;
      auto pc = constOf(*ret);
      if (ret->kind == LV::RetAddr ||
          (pc && image.isExecutable(pc->getZExtValue()))) {
        deeper = d;
        top = slot.at;
      }
    }
    if (!deeper)
      return failAt("a recursion of virtual code whose return address is not "
                    "found",
                    loc),
             false;
    bool more = false; // something else differs
    static const bool trace = getenv("KRAFTWERK_VM_TRACE");
    auto loseByte = [&](int64_t off) {
      more |= loss.bytes.insert(off).second;
      if (trace)
        llvm::errs() << "vm-call " << llvm::utohexstr(e.function)
                     << " differs at stack byte " << off << " (kind "
                     << int(e.bytes.at(off).kind) << ")";
      if (trace) {
        const auto &slot = e.bytes.at(off);
        if (slot.kind == Slot::Const)
          llvm::errs() << " was " << slot.value;
        auto it = m.bytes.find(off + *deeper);
        if (it == m.bytes.end())
          llvm::errs() << " not written";
        else if (it->second.stackOff)
          llvm::errs() << " stack " << *it->second.stackOff;
        else if (it->second.v)
          llvm::errs() << " now byte " << it->second.idx << " of "
                       << it->second.v;
        else
          llvm::errs() << (it->second.retAddr ? " return address" : " untracked");
        llvm::errs() << "\n";
      }
    };
    auto loseReg = [&](unsigned r) {
      more |= loss.regs.insert(r).second;
      if (trace)
        llvm::errs() << "vm-call " << llvm::utohexstr(e.function)
                     << " differs in " << arch->valueName(r) << " (kind "
                     << int(e.regs[r].kind) << ")\n";
    };
    SmallVector<LV> args(state.size());
    std::map<unsigned, std::map<unsigned, Byte>> parts; // input -> its bytes
    for (auto &[off, slot] : e.bytes) {
      if (slot.kind == Slot::Any || slot.kind == Slot::Ret ||
          loss.bytes.count(off))
        continue;
      auto it = m.bytes.find(off + *deeper);
      if (off < top || slot.kind == Slot::Opaque || it == m.bytes.end()) {
        loseByte(off);
        continue;
      }
      const Byte &now = it->second;
      bool same = false;
      APInt k;
      if (slot.kind == Slot::Arg) {
        auto [known, first] = parts[slot.arg].try_emplace(slot.idx, now);
        same = first || equalByte(known->second, now);
      } else if (slot.kind == Slot::Stack) {
        same = now.stackOff && now.stackScale == slot.scale &&
               now.idx == slot.idx && moved.count(*now.stackOff - slot.at);
      } else if (slot.kind == Slot::Const) {
        same = now.v && !now.stackOff && matchPattern(now.v, m_ConstantInt(&k)) &&
               k.extractBits(8, now.idx * 8) == slot.value;
      } else if (now.v && !now.stackOff && !containsUntracked(now.v)) {
        same = true;
        for (unsigned i = 0; i < 8; ++i) {
          BitInfo bit = extractBit(now.v, now.idx * 8 + i);
          if (slot.bits[i] < 0) {
            same &= bit.known && *bit.known == (slot.bits[i] == -2);
            continue;
          }
          if (!bit.known && !bit.sym)
            bit.sym = mach::SliceOp::create(b, loc, b.getI1Type(), now.v,
                                            now.idx * 8 + i);
          args[unsigned(slot.bits[i])] = LV::val(materializeBit(bit, loc));
        }
      }
      if (!same)
        loseByte(off);
    }
    Block *entry = entrySp.getParentBlock();
    for (auto &[arg, bytes] : parts) {
      Type type = entry->getArgument(arg).getType();
      SmallVector<Byte> raw(type.getIntOrFloatBitWidth() / 8);
      for (auto &[i, byte] : bytes)
        raw[i] = byte;
      if (auto v = compose(raw, type, loc))
        args[arg] = *v;
    }
    for (auto [r, slot] : llvm::enumerate(e.regs)) {
      if (slot.kind == Slot::Any || loss.regs.count(r))
        continue;
      bool same = false;
      if (slot.kind == Slot::Arg) {
        if (args[slot.arg].kind == LV::None)
          args[slot.arg] = state[r];
        same = args[slot.arg].kind != LV::None &&
               equalLV(args[slot.arg], state[r]);
      } else if (slot.kind == Slot::Const) {
        auto c = constOf(state[r]);
        same = c && *c == slot.value;
      } else if (slot.kind == Slot::Stack) {
        same = state[r].kind == LV::Stack && state[r].scale == slot.scale &&
               moved.count(state[r].off - slot.at);
      }
      if (!same)
        loseReg(r);
    }
    if (more) {
      if (callee)
        callee->verified = false;
      plan->dirty = true;
      return false;
    }
    std::string name = image.symbolAt(e.function)
                           .value_or(llvm::formatv("sub_{0:x-}", e.function).str());
    assumedCalls.insert(name);
    plan->calledItself |= !callee;
    // Inputs its state there has nothing of (or only what `loss` names) are
    // overwritten or irrelevant.
    for (auto [i, arg] : llvm::enumerate(args))
      if (arg.kind == LV::None && i != arch->spIdx && i != arch->memIdx)
        arg = LV::val(mach::UndefOp::create(
            b, loc, entry->getArgument(unsigned(i)).getType()));
    args[arch->spIdx] = LV::stack(*deeper);
    args[arch->memIdx] = state[arch->memIdx];
    LV target = LV::val(constant(APInt(pw * 8, e.function), loc));
    forcedCall = ImportTarget{target.v, std::move(name), e.function, {}};
    forcedCall->summary = callee ? callee->summary : plan->ownSummary;
    // The return address, for the function as for any other call of it.
    auto ret = readStack(m, *deeper, pw, word, loc, nullptr);
    if (ret && passable(*ret)) {
      auto pushed = std::make_shared<Memory>(m);
      pushed->token = mach::StoreOp::create(
          b, loc, m.token.getType(), ret->v, m.token,
          materializeStackAddr(*deeper, 1, loc));
      args[arch->memIdx] = LV::memory(pushed);
    }
    Block *next = nullptr;
    switch (handleIndirectJump(loc, /*isRet=*/true, target, args, frame, env,
                               next)) {
    case JumpOutcome::Failed:
      return false;
    case JumpOutcome::Returned:
      emitReturn(loc, args);
      return false;
    case JumpOutcome::Continue:
      blk = next;
      return true;
    }
    return false;
  }

  /// The value that the `w` bits of `v` at `off` are bits of, at `off` then:
  /// looks through slices, insertions, concatenations and zero extensions.
  static Value partOf(Value v, unsigned &off, unsigned w) {
    while (Operation *def = v.getDefiningOp()) {
      if (auto sl = dyn_cast<mach::SliceOp>(def)) {
        off += sl.getOffset();
        v = sl.getInput();
        continue;
      }
      if (auto ins = dyn_cast<mach::InsertOp>(def)) {
        unsigned at = ins.getOffset();
        unsigned n = ins.getValue().getType().getIntOrFloatBitWidth();
        if (off >= at && off + w <= at + n) {
          off -= at;
          v = ins.getValue();
          continue;
        }
        if (off + w <= at || off >= at + n) {
          v = ins.getDest();
          continue;
        }
        return v;
      }
      if (auto ext = dyn_cast<arith::ExtUIOp>(def)) {
        if (off + w > ext.getIn().getType().getIntOrFloatBitWidth())
          return v;
        v = ext.getIn();
        continue;
      }
      auto cat = dyn_cast<mach::ConcatOp>(def);
      if (!cat)
        return v;
      unsigned pos = 0;
      Value inside;
      for (Value part : cat.getParts()) {
        unsigned n = part.getType().getIntOrFloatBitWidth();
        if (off >= pos && off + w <= pos + n) {
          inside = part;
          break;
        }
        pos += n;
      }
      if (!inside)
        return v;
      off -= pos;
      v = inside;
    }
    return v;
  }

  /// `lv` was needed as a constant: the constants merged into it belong into
  /// the keys of the points that merged them.
  void blame(const LV &lv) {
    if (!plan || plan->dirty || !lv.v)
      return;
    DenseMap<Block *, Header *> byBlock;
    for (auto &[key, h] : headers)
      byBlock[h.block] = &h;
    SmallVector<Value> work{lv.v};
    DenseSet<Value> seen;
    while (!work.empty()) {
      Value v = work.pop_back_val();
      if (isa<mach::MemType>(v.getType()) || !seen.insert(v).second)
        continue;
      if (Operation *def = v.getDefiningOp()) {
        llvm::append_range(work, def->getOperands());
        continue;
      }
      auto arg = cast<BlockArgument>(v);
      Header *h = byBlock.lookup(arg.getOwner());
      if (!h)
        continue;
      bool constantIn = false;
      for (auto &in : h->incoming) {
        constantIn |= matchPattern(in[arg.getArgNumber()], m_Constant());
        work.push_back(in[arg.getArgNumber()]);
      }
      if (!constantIn)
        continue;
      const auto &slot = h->args[arg.getArgNumber()];
      LoopPlan::Control &c = plan->control[h->base];
      if (slot.kind == Header::Arg::Reg)
        plan->dirty |= c.regs.insert(unsigned(slot.at)).second;
      else
        for (unsigned i = 0; i < slot.bytes; ++i)
          plan->dirty |= c.bytes.insert(slot.at + i).second;
    }
  }

  static bool equalPendingStores(ArrayRef<PendingStore> a,
                                 ArrayRef<PendingStore> b) {
    if (a.size() != b.size())
      return false;
    for (size_t i = 0; i < a.size(); ++i)
      if (!sameValue(a[i].addr, b[i].addr) || !sameValue(a[i].val, b[i].val))
        return false;
    return true;
  }

  static bool equalLV(const LV &a, const LV &b) {
    if (a.kind != b.kind)
      return false;
    switch (a.kind) {
    case LV::None:
    case LV::RetAddr:
      return true;
    case LV::Stack:
      return a.off == b.off && a.scale == b.scale;
    case LV::StackSelect:
      return a.off == b.off && a.off2 == b.off2 && sameValue(a.v, b.v);
    case LV::Val:
      return sameValue(a.v, b.v);
    case LV::Mem: {
      if (a.mem == b.mem)
        return true;
      if (a.mem->token != b.mem->token ||
          a.mem->unknownStore != b.mem->unknownStore ||
          a.mem->externalCall != b.mem->externalCall ||
          a.mem->bytes.size() != b.mem->bytes.size() ||
          a.mem->globals.size() != b.mem->globals.size() ||
          !equalPendingStores(a.mem->pendingStores, b.mem->pendingStores))
        return false;
      for (auto itA = a.mem->bytes.begin(), itB = b.mem->bytes.begin();
           itA != a.mem->bytes.end(); ++itA, ++itB)
        if (itA->first != itB->first || !equalByte(itA->second, itB->second))
          return false;
      for (auto itA = a.mem->globals.begin(), itB = b.mem->globals.begin();
           itA != a.mem->globals.end(); ++itA, ++itB)
        if (itA->first != itB->first || !equalByte(itA->second, itB->second))
          return false;
      return true;
    }
    }
    return false;
  }

  Value extractByteVal(const Byte &byte, Location loc) {
    unsigned vw = byte.v.getType().getIntOrFloatBitWidth();
    if (byte.idx == 0 && vw == 8)
      return byte.v;
    APInt k;
    if (matchPattern(byte.v, m_ConstantInt(&k)))
      return constant(k.extractBits(8, byte.idx * 8), loc);
    return mach::SliceOp::create(b, loc, b.getI8Type(), byte.v, byte.idx * 8);
  }

  std::optional<LV> mergeLV(Value cond, const LV &t, const LV &f,
                            Location loc) {
    if (equalLV(t, f))
      return t;
    if (t.kind == LV::None || f.kind == LV::None)
      return LV();
    if (t.kind == LV::Val && f.kind == LV::Val &&
        t.v.getType() == f.v.getType()) {
      if (!cond || containsUntracked(t.v) || containsUntracked(f.v))
        return LV();
      Value sel = arith::SelectOp::create(b, loc, cond, t.v, f.v);
      return LV::val(sel);
    }
    if (t.kind == LV::Mem && f.kind == LV::Mem) {
      if (t.mem->token != f.mem->token ||
          t.mem->unknownStore != f.mem->unknownStore ||
          t.mem->externalCall != f.mem->externalCall ||
          t.mem->stackEscaped != f.mem->stackEscaped ||
          t.mem->escapedFloor != f.mem->escapedFloor ||
          t.mem->globals != f.mem->globals ||
          !equalPendingStores(t.mem->pendingStores, f.mem->pendingStores))
        return std::nullopt;
      auto merged = std::make_shared<Memory>();
      merged->token = t.mem->token;
      merged->globals = t.mem->globals;
      merged->pendingStores = t.mem->pendingStores;
      merged->unknownStore = t.mem->unknownStore;
      merged->externalCall = t.mem->externalCall;
      merged->stackEscaped = t.mem->stackEscaped;
      merged->escapedFloor = t.mem->escapedFloor;
      // Merge stack bytes present in either arm.
      DenseMap<std::pair<Value, Value>, Value> wholes;
      // Written on one arm only: on the other it is as before both, which is
      // not how it is after them.
      auto oneArm = [&](const std::pair<const int64_t, Byte> &at, bool inTrue) {
        const auto &[off, byte] = at;
        Byte &out = merged->bytes[off];
        if (!cond || !byte.v || byte.stackOff || containsUntracked(byte.v) ||
            !neverWritten(*merged, off))
          return;
        Value now = extractByteVal(byte, loc), before = unwritten(off, loc);
        out = Byte{arith::SelectOp::create(b, loc, cond, inTrue ? now : before,
                                           inTrue ? before : now),
                   std::nullopt, 0, 0, 0, false};
      };
      auto itT = t.mem->bytes.begin(), endT = t.mem->bytes.end();
      auto itF = f.mem->bytes.begin(), endF = f.mem->bytes.end();
      while (itT != endT && itF != endF) {
        if (itT->first < itF->first) {
          oneArm(*itT++, true);
        } else if (itF->first < itT->first) {
          oneArm(*itF++, false);
        } else {
          int64_t off = itT->first;
          if (equalByte(itT->second, itF->second)) {
            merged->bytes[off] = itT->second;
          } else if (cond && itT->second.v && itF->second.v &&
                     !containsUntracked(itT->second.v) &&
                     !containsUntracked(itF->second.v)) {
            const Byte &bt = itT->second, &bf = itF->second;
            if (bt.idx == bf.idx && bt.v.getType() == bf.v.getType()) {
              // Bytes of the same two values stay together.
              Value &whole = wholes[{bt.v, bf.v}];
              if (!whole)
                whole = arith::SelectOp::create(b, loc, cond, bt.v, bf.v);
              merged->bytes[off] =
                  Byte{whole, std::nullopt, 0, 0, bt.idx, false};
            } else {
              Value sel = arith::SelectOp::create(
                  b, loc, cond, extractByteVal(bt, loc),
                  extractByteVal(bf, loc));
              merged->bytes[off] = Byte{sel, std::nullopt, 0, 0, 0, false};
            }
          } else if (cond && itT->second.stackOff && itF->second.stackOff &&
                     itT->second.stackScale == 1 &&
                     itF->second.stackScale == 1 &&
                     itT->second.idx == itF->second.idx) {
            merged->bytes[off] =
                Byte{cond, *itT->second.stackOff, *itF->second.stackOff, 2,
                     itT->second.idx, false};
          } else {
            // Written on both arms with unmergeable/untracked values: mark as
            // written-but-untracked rather than dropping the slot.
            merged->bytes[off] = Byte{};
          }
          ++itT;
          ++itF;
        }
      }
      for (; itT != endT; ++itT)
        oneArm(*itT, true);
      for (; itF != endF; ++itF)
        oneArm(*itF, false);
      return LV::memory(merged);
    }
    return std::nullopt;
  }

  /// Bounded speculative evaluation of a diamond `cf.cond_br` whose condition
  /// is symbolic: if both arms reconverge to the same block (or to the same
  /// `return` / `mach.jump_indirect` target) without side effects, merges
  /// their states with `arith.select` and continues evaluation.
  std::optional<DiamondMerge>
  evalDiamond(cf::CondBranchOp cbr, Value cond, const DenseMap<Value, LV> &env,
              const Frame &frame, unsigned depth) {
    if (diamondDepth >= 4)
      return std::nullopt;

    Block *outBlk = b.getInsertionBlock();
    Operation *mark = outBlk->empty() ? nullptr : &outBlk->back();
    unsigned savedEval = stats.evaluated;
    auto savedFetch = lastFetch;
    std::string savedFailure = failure;
    auto savedAssumptions = stats.assumptions;
    unsigned savedDepth = diamondDepth;

    auto rollback = [&]() -> std::nullopt_t {
      while (!outBlk->empty() && &outBlk->back() != mark) {
        Operation *tail = &outBlk->back();
        for (Value r : tail->getResults()) {
          untrackedUndefs.erase(r);
          if (r == stackBitsSym)
            stackBitsSym = Value();
          if (r == retAddrSym)
            retAddrSym = Value();
        }
        tail->dropAllUses();
        tail->erase();
      }
      argBits.clear(); // of values that may be gone
      untrackedIn.clear();
      b.setInsertionPointToEnd(outBlk);
      stats.evaluated = savedEval;
      lastFetch = savedFetch;
      failure = savedFailure;
      stats.assumptions = savedAssumptions;
      diamondDepth = savedDepth;
      return std::nullopt;
    };

    struct SideState {
      enum Kind { Running, Stopped, Return, IndirectJump } status = Running;
      Block *cur = nullptr;
      SmallVector<LV> vals;
      DenseMap<Value, LV> senv;
      Frame sframe;
      Location termLoc;
      bool isRet = false;
      LV target;
      std::map<Block *, SmallVector<LV>> visited;
      std::optional<std::pair<uint64_t, uint64_t>> fetch;
      SideState(Location l, const Frame &f) : sframe(f), termLoc(l) {}
    };

    auto stepOneBlock = [&](SideState &st) {
      if (st.status != SideState::Running)
        return;
      lastFetch = st.fetch;
      st.visited.try_emplace(st.cur, st.vals);
      for (auto [arg, lv] : llvm::zip(st.cur->getArguments(), st.vals))
        st.senv[arg] = lv;
      for (Operation &op : st.cur->without_terminator()) {
        if (!evalOp(op, st.senv, st.sframe, depth)) {
          st.status = SideState::Stopped;
          return;
        }
      }
      st.fetch = lastFetch;
      Operation *term = st.cur->getTerminator();
      if (auto ret = dyn_cast<func::ReturnOp>(term)) {
        st.status = SideState::Return;
        st.termLoc = ret.getLoc();
        st.vals.clear();
        for (Value v : ret.getOperands())
          st.vals.push_back(st.senv.lookup(v));
        return;
      }
      if (auto jmp = dyn_cast<mach::JumpIndirectOp>(term)) {
        st.status = SideState::IndirectJump;
        st.termLoc = jmp.getLoc();
        st.isRet = jmp->hasAttr("kraftwerk.ret");
        st.target = st.senv.lookup(jmp.getTarget());
        st.vals.clear();
        for (Value v : jmp.getState())
          st.vals.push_back(st.senv.lookup(v));
        return;
      }
      if (auto br = dyn_cast<cf::BranchOp>(term)) {
        st.vals.clear();
        for (Value v : br.getDestOperands())
          st.vals.push_back(st.senv.lookup(v));
        st.cur = br.getDest();
        return;
      }
      if (auto icbr = dyn_cast<cf::CondBranchOp>(term)) {
        LV clv = st.senv.lookup(icbr.getCondition());
        auto c = constOf(clv);
        if (!c && clv.kind == LV::Val && !containsUntracked(clv.v) &&
            opts.resolve.proveCondition) {
          if (auto proven = opts.resolve.proveCondition(clv.v))
            c = APInt(1, *proven ? 1 : 0);
        }
        if (c) {
          bool taken = !c->isZero();
          st.vals.clear();
          auto ops = taken ? icbr.getTrueDestOperands()
                           : icbr.getFalseDestOperands();
          for (Value v : ops)
            st.vals.push_back(st.senv.lookup(v));
          st.cur = taken ? icbr.getTrueDest() : icbr.getFalseDest();
          return;
        }
        Value nestedCond =
            (clv.kind == LV::Val && !containsUntracked(clv.v)) ? clv.v : Value();
        if (auto nested =
                evalDiamond(icbr, nestedCond, st.senv, st.sframe, depth)) {
            st.fetch = lastFetch;
            if (nested->kind == DiamondMerge::Block) {
              st.cur = nested->blk;
              st.vals = std::move(nested->vals);
              return;
            }
            if (nested->kind == DiamondMerge::Return) {
              st.status = SideState::Return;
              st.termLoc = nested->loc;
              st.vals = std::move(nested->vals);
              return;
            }
            st.status = SideState::IndirectJump;
            st.termLoc = nested->loc;
            st.isRet = nested->isRet;
            st.target = nested->target;
            st.vals = std::move(nested->vals);
            return;
          }
        st.status = SideState::Stopped;
        return;
      }
      st.status = SideState::Stopped;
    };

    SideState sideT(cbr.getLoc(), frame);
    sideT.cur = cbr.getTrueDest();
    sideT.senv = env;
    sideT.fetch = savedFetch;
    for (Value v : cbr.getTrueDestOperands())
      sideT.vals.push_back(env.lookup(v));

    SideState sideF(cbr.getLoc(), frame);
    sideF.cur = cbr.getFalseDest();
    sideF.senv = env;
    sideF.fetch = savedFetch;
    for (Value v : cbr.getFalseDestOperands())
      sideF.vals.push_back(env.lookup(v));

    ++diamondDepth;
    Block *mergeBlk = nullptr;
    SmallVector<LV> trueMergeVals, falseMergeVals;
    constexpr unsigned kMaxSteps = 128;
    for (unsigned step = 0; step < kMaxSteps; ++step) {
      if (sideT.status == SideState::Running &&
          sideF.status == SideState::Running && sideT.cur == sideF.cur) {
        mergeBlk = sideT.cur;
        trueMergeVals = sideT.vals;
        falseMergeVals = sideF.vals;
        break;
      }
      if (sideT.status == SideState::Running) {
        if (auto it = sideF.visited.find(sideT.cur); it != sideF.visited.end()) {
          mergeBlk = sideT.cur;
          trueMergeVals = sideT.vals;
          falseMergeVals = it->second;
          break;
        }
        stepOneBlock(sideT);
      }
      if (sideF.status == SideState::Running) {
        if (auto it = sideT.visited.find(sideF.cur); it != sideT.visited.end()) {
          mergeBlk = sideF.cur;
          trueMergeVals = it->second;
          falseMergeVals = sideF.vals;
          break;
        }
        stepOneBlock(sideF);
      }
      if (sideT.status != SideState::Running &&
          sideF.status != SideState::Running)
        break;
    }
    diamondDepth = savedDepth;

    // Preserve lastFetch if both arms agreed on it.
    lastFetch = (sideT.fetch == sideF.fetch) ? sideT.fetch : savedFetch;

    auto mergeList = [&](ArrayRef<LV> ts, ArrayRef<LV> fs,
                         Location loc) -> std::optional<SmallVector<LV>> {
      if (ts.size() != fs.size())
        return std::nullopt;
      SmallVector<LV> out;
      out.reserve(ts.size());
      for (auto [tv, fv] : llvm::zip(ts, fs)) {
        auto m = mergeLV(cond, tv, fv, loc);
        if (!m)
          return std::nullopt;
        if (diamondDepth == 0 && m->kind == LV::Mem &&
            !m->mem->pendingStores.empty()) {
          auto flushed = std::make_shared<Memory>(*m->mem);
          for (const PendingStore &ps : flushed->pendingStores)
            flushed->token = mach::StoreOp::create(
                b, ps.loc, flushed->token.getType(), ps.val, flushed->token,
                ps.addr);
          flushed->pendingStores.clear();
          m = LV::memory(flushed);
        }
        out.push_back(std::move(*m));
      }
      return out;
    };

    // Case 1: Both arms reconverged at a common block.
    if (mergeBlk) {
      auto merged = mergeList(trueMergeVals, falseMergeVals, cbr.getLoc());
      if (!merged)
        return rollback();
      DiamondMerge dm(cbr.getLoc());
      dm.kind = DiamondMerge::Block;
      dm.blk = mergeBlk;
      dm.vals = std::move(*merged);
      return dm;
    }

    // Case 2: Both arms reached `func.return`.
    if (sideT.status == SideState::Return &&
        sideF.status == SideState::Return) {
      auto merged = mergeList(sideT.vals, sideF.vals, sideT.termLoc);
      if (!merged)
        return rollback();
      DiamondMerge dm(sideT.termLoc);
      dm.kind = DiamondMerge::Return;
      dm.vals = std::move(*merged);
      return dm;
    }

    // Case 3: Both arms reached `mach.jump_indirect` with the same target.
    if (sideT.status == SideState::IndirectJump &&
        sideF.status == SideState::IndirectJump &&
        sideT.isRet == sideF.isRet) {
      bool sameTarget = false;
      LV mergedTarget = sideT.target;
      if (sideT.target.kind == LV::RetAddr &&
          sideF.target.kind == LV::RetAddr) {
        sameTarget = true;
      } else if (auto ct = constOf(sideT.target),
                 cf = constOf(sideF.target);
                 ct && cf && *ct == *cf) {
        sameTarget = true;
      } else if (auto it = matchImportTarget(sideT.target),
                 if_ = matchImportTarget(sideF.target);
                 it && if_ && it->key == if_->key) {
        sameTarget = true;
      } else if (sideT.target.kind == LV::Val && sideF.target.kind == LV::Val &&
                 equalLV(sideT.target, sideF.target)) {
        sameTarget = true;
      }
      if (sameTarget) {
        auto merged = mergeList(sideT.vals, sideF.vals, sideT.termLoc);
        if (!merged)
          return rollback();
        DiamondMerge dm(sideT.termLoc);
        dm.kind = DiamondMerge::IndirectJump;
        dm.isRet = sideT.isRet;
        dm.target = mergedTarget;
        dm.vals = std::move(*merged);
        return dm;
      }
    }

    return rollback();
  }

  /// Extracts bit `bit` of integer SSA value `v`, returning either a known
  /// constant bit (`known`), a symbolic i1 `sym`, or neither if unknown.
  struct BitInfo {
    std::optional<bool> known;
    Value sym;
    bool inverted = false; // if sym is set: value is (inverted ? !sym : sym)
  };

  /// The bits of `v` that are 0, and those that are 1, whatever the inputs.
  /// Both have to be followed: the flag merges of some virtual machines are
  /// `~(~f | mask)`, where the zeros come from ones below the complement.
  llvm::KnownBits knownBits(Value v) const {
    DenseMap<Value, llvm::KnownBits> memo;
    return knownBits(v, memo, 0);
  }
  llvm::KnownBits knownBits(Value v, DenseMap<Value, llvm::KnownBits> &memo,
                            unsigned depth) const {
    auto it = dyn_cast<IntegerType>(v.getType());
    if (!it)
      return llvm::KnownBits(1);
    unsigned w = it.getWidth();
    llvm::KnownBits out(w);
    APInt k;
    if (matchPattern(v, m_ConstantInt(&k)))
      return llvm::KnownBits::makeConstant(k);
    if (auto known = memo.find(v); known != memo.end())
      return known->second;
    if (auto known = argKnown.find(v); known != argKnown.end())
      return known->second;
    Operation *def = v.getDefiningOp();
    if (!def || depth > kMaxBitDepth)
      return out;
    auto of = [&](Value x) { return knownBits(x, memo, depth + 1); };
    if (isa<arith::AndIOp>(def)) {
      out = of(def->getOperand(0)) & of(def->getOperand(1));
    } else if (isa<arith::OrIOp>(def)) {
      out = of(def->getOperand(0)) | of(def->getOperand(1));
    } else if (isa<arith::XOrIOp>(def)) {
      out = of(def->getOperand(0)) ^ of(def->getOperand(1));
    } else if (isa<arith::AddIOp>(def)) {
      out = llvm::KnownBits::add(of(def->getOperand(0)), of(def->getOperand(1)));
    } else if (isa<arith::SubIOp>(def)) {
      out = llvm::KnownBits::sub(of(def->getOperand(0)), of(def->getOperand(1)));
    } else if (auto ext = dyn_cast<arith::ExtUIOp>(def)) {
      out = of(ext.getIn()).zext(w);
    } else if (auto ext = dyn_cast<arith::ExtSIOp>(def)) {
      out = of(ext.getIn()).sext(w);
    } else if (auto tr = dyn_cast<arith::TruncIOp>(def)) {
      out = of(tr.getIn()).trunc(w);
    } else if (isa<arith::ShLIOp, arith::ShRUIOp>(def)) {
      if (matchPattern(def->getOperand(1), m_ConstantInt(&k))) {
        uint64_t sh = k.getLimitedValue(w);
        llvm::KnownBits x = of(def->getOperand(0));
        if (isa<arith::ShLIOp>(def)) {
          out.Zero = x.Zero.shl(sh) | APInt::getLowBitsSet(w, sh);
          out.One = x.One.shl(sh);
        } else {
          out.Zero = x.Zero.lshr(sh) | APInt::getHighBitsSet(w, sh);
          out.One = x.One.lshr(sh);
        }
      }
    } else if (auto sl = dyn_cast<mach::SliceOp>(def)) {
      out = of(sl.getInput()).extractBits(w, sl.getOffset());
    } else if (auto ins = dyn_cast<mach::InsertOp>(def)) {
      out = of(ins.getDest());
      out.insertBits(of(ins.getValue()), ins.getOffset());
    } else if (auto cat = dyn_cast<mach::ConcatOp>(def)) {
      unsigned pos = 0;
      for (Value part : cat.getParts()) {
        llvm::KnownBits p = of(part);
        out.insertBits(p, pos);
        pos += p.getBitWidth();
      }
    }
    memo.insert({v, out});
    return out;
  }

  /// Nothing is known but that it is a bit of `v`.
  static bool isBitItself(const BitInfo &bi, Value v) {
    auto slice = bi.sym ? bi.sym.getDefiningOp<mach::SliceOp>() : nullptr;
    return slice && !bi.inverted && slice.getInput() == v;
  }

  Value materializeBit(const BitInfo &bi, Location loc) {
    if (bi.known)
      return constant(APInt(1, *bi.known ? 1 : 0), loc);
    if (!bi.inverted)
      return bi.sym;
    return arith::XOrIOp::create(b, loc, bi.sym, constant(APInt(1, 1), loc));
  }

  DenseMap<std::pair<Value, unsigned>, Value> argBits;
  /// Bit `bit` of `v`: known, or a symbol (inverted or not); the bit itself if
  /// nothing more can be said. Neither: `v` holds something untracked.
  BitInfo extractBit(Value v, unsigned bit) {
    BitSearch search;
    return extractBit(v, bit, search, 0);
  }
  struct BitSearch {
    std::map<std::pair<void *, unsigned>, BitInfo> bits;
    DenseMap<Value, llvm::KnownBits> known;
  };
  BitInfo extractBit(Value v, unsigned bit, BitSearch &search, unsigned depth) {
    if (!v)
      return {};
    auto key = std::make_pair(v.getAsOpaquePointer(), bit);
    if (auto it = search.bits.find(key); it != search.bits.end())
      return it->second;
    BitInfo out = depth > kMaxBitDepth ? BitInfo{}
                                       : bitOf(v, bit, search, depth);
    auto type = dyn_cast<IntegerType>(v.getType());
    if (!out.known && !out.sym && type) {
      llvm::KnownBits known = knownBits(v, search.known, 0);
      if (bit < known.getBitWidth() && (known.Zero | known.One)[bit])
        out.known = bool(known.One[bit]);
    }
    if (!out.known && !out.sym && type && v != entrySp &&
        !containsUntracked(v)) {
      if (auto arg = dyn_cast<BlockArgument>(v)) {
        Value &sym = argBits[{v, bit}];
        if (!sym) {
          OpBuilder::InsertionGuard g(b);
          b.setInsertionPointToStart(arg.getOwner());
          sym = mach::SliceOp::create(b, arg.getLoc(), b.getI1Type(), v, bit);
        }
        out.sym = sym;
      } else {
        out.sym =
            mach::SliceOp::create(b, v.getLoc(), b.getI1Type(), v, bit);
      }
    }
    search.bits[key] = out;
    return out;
  }
  static constexpr unsigned kMaxBitDepth = 256;
  BitInfo bitOf(Value v, unsigned bit, BitSearch &search, unsigned depth) {
    auto it = dyn_cast<IntegerType>(v.getType());
    if (!it)
      return {};
    unsigned w = it.getWidth();
    if (bit >= w)
      return {false, Value(), false};
    APInt k;
    if (matchPattern(v, m_ConstantInt(&k)))
      return {k[bit], Value(), false};
    if (w == 1 && bit == 0 &&
        !isa_and_nonnull<mach::SliceOp, arith::TruncIOp>(v.getDefiningOp()))
      return containsUntracked(v) ? BitInfo{} : BitInfo{std::nullopt, v, false};
    Operation *def = v.getDefiningOp();
    if (!def)
      return {};
    Location loc = def->getLoc();
    if (auto ext = dyn_cast<arith::ExtUIOp>(def)) {
      unsigned sw = ext.getIn().getType().getIntOrFloatBitWidth();
      if (bit >= sw)
        return {false, Value(), false};
      return extractBit(ext.getIn(), bit, search, depth + 1);
    }
    if (auto ext = dyn_cast<arith::ExtSIOp>(def)) {
      unsigned sw = ext.getIn().getType().getIntOrFloatBitWidth();
      return extractBit(ext.getIn(), bit >= sw ? sw - 1 : bit, search, depth + 1);
    }
    if (auto tr = dyn_cast<arith::TruncIOp>(def))
      return extractBit(tr.getIn(), bit, search, depth + 1);
    if (auto sl = dyn_cast<mach::SliceOp>(def))
      return extractBit(sl.getInput(), bit + sl.getOffset(), search, depth + 1);
    if (auto ins = dyn_cast<mach::InsertOp>(def)) {
      unsigned io = ins.getOffset();
      unsigned iw = ins.getValue().getType().getIntOrFloatBitWidth();
      if (bit >= io && bit < io + iw)
        return extractBit(ins.getValue(), bit - io, search, depth + 1);
      return extractBit(ins.getDest(), bit, search, depth + 1);
    }
    if (auto shl = dyn_cast<arith::ShLIOp>(def)) {
      if (matchPattern(shl.getRhs(), m_ConstantInt(&k))) {
        uint64_t sh = k.getZExtValue();
        if (sh >= w || bit < sh)
          return {false, Value(), false};
        return extractBit(shl.getLhs(), bit - unsigned(sh), search, depth + 1);
      }
      return {};
    }
    if (auto shr = dyn_cast<arith::ShRUIOp>(def)) {
      if (matchPattern(shr.getRhs(), m_ConstantInt(&k))) {
        uint64_t sh = k.getZExtValue();
        if (sh >= w || bit + sh >= w)
          return {false, Value(), false};
        return extractBit(shr.getLhs(), bit + unsigned(sh), search, depth + 1);
      }
      return {};
    }
    if (auto cat = dyn_cast<mach::ConcatOp>(def)) {
      unsigned pos = 0;
      for (Value part : cat.getParts()) {
        unsigned pw = part.getType().getIntOrFloatBitWidth();
        if (bit >= pos && bit < pos + pw)
          return extractBit(part, bit - pos, search, depth + 1);
        pos += pw;
      }
      return {};
    }
    auto xorOfBits = [&](Value x, Value y) -> BitInfo {
      BitInfo a = extractBit(x, bit, search, depth + 1);
      BitInfo b2 = extractBit(y, bit, search, depth + 1);
      if (a.known && b2.known)
        return {*a.known ^ *b2.known, Value(), false};
      if (a.known) {
        if (*a.known && b2.sym)
          b2.inverted = !b2.inverted;
        return b2;
      }
      if (b2.known) {
        if (*b2.known && a.sym)
          a.inverted = !a.inverted;
        return a;
      }
      if (a.sym && b2.sym) {
        if (sameValue(a.sym, b2.sym))
          return {a.inverted != b2.inverted, Value(), false};
        return {std::nullopt, arith::XOrIOp::create(b, loc, a.sym, b2.sym),
                a.inverted != b2.inverted};
      }
      return {};
    };
    if (isa<arith::AddIOp, arith::SubIOp>(def)) {
      // A flag made a mask (`neg`, `sbb`, flag - 1): with one unknown bit in
      // one operand there are two results.
      llvm::KnownBits x = knownBits(def->getOperand(0), search.known, 0),
                      y = knownBits(def->getOperand(1), search.known, 0);
      bool left = !x.isConstant();
      const llvm::KnownBits &open = left ? x : y;
      APInt unknown = ~(open.Zero | open.One);
      if (left != !y.isConstant() && unknown.isPowerOf2()) {
        auto result = [&](const APInt &value) {
          const APInt &p = left ? value : x.getConstant();
          const APInt &q = left ? y.getConstant() : value;
          return isa<arith::AddIOp>(def) ? p + q : p - q;
        };
        bool one = result(open.One | unknown)[bit], zero = result(open.One)[bit];
        if (one == zero)
          return {one, Value(), false};
        BitInfo flag = extractBit(def->getOperand(left ? 0 : 1),
                                  unknown.logBase2(), search, depth + 1);
        if (flag.known)
          return {*flag.known ? one : zero, Value(), false};
        if (flag.sym && zero)
          flag.inverted = !flag.inverted;
        return flag;
      }
    }
    if (auto addOp = dyn_cast<arith::AddIOp>(def)) {
      // No carry into `bit` if the bits below are disjoint: it is the
      // exclusive or of both (two flags added up: `SF + OF` for `jl`).
      APInt overlap = ~knownBits(addOp.getLhs(), search.known, 0).Zero &
                      ~knownBits(addOp.getRhs(), search.known, 0).Zero;
      if ((overlap & APInt::getLowBitsSet(w, bit)).isZero())
        return xorOfBits(addOp.getLhs(), addOp.getRhs());
      return {};
    }
    if (auto orOp = dyn_cast<arith::OrIOp>(def)) {
      BitInfo a = extractBit(orOp.getLhs(), bit, search, depth + 1);
      if (a.known && *a.known)
        return {true, Value(), false};
      BitInfo b2 = extractBit(orOp.getRhs(), bit, search, depth + 1);
      if (b2.known && *b2.known)
        return {true, Value(), false};
      if (a.known && !*a.known)
        return b2;
      if (b2.known && !*b2.known)
        return a;
      if (a.sym && b2.sym) {
        if (sameValue(a.sym, b2.sym))
          return a.inverted == b2.inverted ? a : BitInfo{true, Value(), false};
        Value va = materializeBit(a, loc), vb = materializeBit(b2, loc);
        return {std::nullopt, arith::OrIOp::create(b, loc, va, vb), false};
      }
      return {};
    }
    if (auto andOp = dyn_cast<arith::AndIOp>(def)) {
      BitInfo a = extractBit(andOp.getLhs(), bit, search, depth + 1);
      if (a.known && !*a.known)
        return {false, Value(), false};
      BitInfo b2 = extractBit(andOp.getRhs(), bit, search, depth + 1);
      if (b2.known && !*b2.known)
        return {false, Value(), false};
      if (a.known && *a.known)
        return b2;
      if (b2.known && *b2.known)
        return a;
      if (a.sym && b2.sym) {
        if (sameValue(a.sym, b2.sym))
          return a.inverted == b2.inverted ? a : BitInfo{false, Value(), false};
        Value va = materializeBit(a, loc), vb = materializeBit(b2, loc);
        return {std::nullopt, arith::AndIOp::create(b, loc, va, vb), false};
      }
      return {};
    }
    if (auto xorOp = dyn_cast<arith::XOrIOp>(def))
      return xorOfBits(xorOp.getLhs(), xorOp.getRhs());
    return {};
  }

  std::map<void *, std::optional<TwoValued>> twoValued; // of this search
  std::optional<TwoValued> matchTwoValued(Value v, Location loc,
                                          unsigned depth = 0) {
    if (!v || depth > kMaxBitDepth)
      return std::nullopt;
    if (!depth)
      twoValued.clear();
    if (auto it = twoValued.find(v.getAsOpaquePointer()); it != twoValued.end())
      return it->second;
    auto out = matchTwoValuedOp(v, loc, depth);
    twoValued[v.getAsOpaquePointer()] = out;
    return out;
  }
  std::optional<TwoValued> matchTwoValuedOp(Value v, Location loc,
                                            unsigned depth) {
    auto it = dyn_cast<IntegerType>(v.getType());
    if (!it)
      return std::nullopt;
    unsigned w = it.getWidth();
    APInt k;
    if (matchPattern(v, m_ConstantInt(&k)))
      return TwoValued{Value(), k, k};
    Operation *def = v.getDefiningOp();
    if (w == 1) {
      // A bit of something that has two values itself: by its condition.
      if (auto sl = dyn_cast_or_null<mach::SliceOp>(def))
        if (auto of = matchTwoValued(sl.getInput(), loc, depth + 1)) {
          APInt t = of->cTrue.extractBits(1, sl.getOffset()),
                f = of->cFalse.extractBits(1, sl.getOffset());
          return TwoValued{t == f ? Value() : of->cond, t, f};
        }
      return TwoValued{v, APInt(1, 1), APInt(1, 0)};
    }
    if (!def)
      return std::nullopt;

    auto collapse = [](TwoValued tv) -> TwoValued {
      if (tv.cond && tv.cTrue == tv.cFalse)
        tv.cond = Value();
      return tv;
    };

    auto combine = [&](Value x, Value y, auto fn) -> std::optional<TwoValued> {
      auto a = matchTwoValued(x, loc, depth + 1);
      if (!a)
        return std::nullopt;
      auto b2 = matchTwoValued(y, loc, depth + 1);
      if (!b2)
        return std::nullopt;
      if (!a->cond)
        return collapse(
            TwoValued{b2->cond, fn(a->cTrue, b2->cTrue), fn(a->cFalse, b2->cFalse)});
      if (!b2->cond)
        return collapse(
            TwoValued{a->cond, fn(a->cTrue, b2->cTrue), fn(a->cFalse, b2->cFalse)});
      if (sameValue(a->cond, b2->cond))
        return collapse(
            TwoValued{a->cond, fn(a->cTrue, b2->cTrue), fn(a->cFalse, b2->cFalse)});
      // Check if one condition is `!other`.
      auto isNot = [&](Value c1, Value c2) -> bool {
        if (auto xo = c1.getDefiningOp<arith::XOrIOp>()) {
          APInt ck;
          if (matchPattern(xo.getRhs(), m_ConstantInt(&ck)) && ck.isAllOnes() &&
              sameValue(xo.getLhs(), c2))
            return true;
          if (matchPattern(xo.getLhs(), m_ConstantInt(&ck)) && ck.isAllOnes() &&
              sameValue(xo.getRhs(), c2))
            return true;
        }
        return false;
      };
      if (isNot(a->cond, b2->cond) || isNot(b2->cond, a->cond))
        return collapse(
            TwoValued{a->cond, fn(a->cTrue, b2->cFalse), fn(a->cFalse, b2->cTrue)});
      return std::nullopt;
    };

    if (auto sel = dyn_cast<arith::SelectOp>(def)) {
      APInt kt, kf;
      if (matchPattern(sel.getTrueValue(), m_ConstantInt(&kt)) &&
          matchPattern(sel.getFalseValue(), m_ConstantInt(&kf)))
        return collapse(TwoValued{sel.getCondition(), kt, kf});
      return std::nullopt;
    }
    if (auto ext = dyn_cast<arith::ExtUIOp>(def)) {
      if (auto sub = matchTwoValued(ext.getIn(), loc, depth + 1))
        return collapse(TwoValued{sub->cond, sub->cTrue.zext(w),
                                  sub->cFalse.zext(w)});
      return std::nullopt;
    }
    if (auto ext = dyn_cast<arith::ExtSIOp>(def)) {
      if (auto sub = matchTwoValued(ext.getIn(), loc, depth + 1))
        return collapse(TwoValued{sub->cond, sub->cTrue.sext(w),
                                  sub->cFalse.sext(w)});
      return std::nullopt;
    }
    if (auto tr = dyn_cast<arith::TruncIOp>(def)) {
      if (auto sub = matchTwoValued(tr.getIn(), loc, depth + 1))
        return collapse(TwoValued{sub->cond, sub->cTrue.trunc(w),
                                  sub->cFalse.trunc(w)});
      return std::nullopt;
    }
    if (auto sl = dyn_cast<mach::SliceOp>(def)) {
      unsigned off = sl.getOffset();
      if (auto cat = sl.getInput().getDefiningOp<mach::ConcatOp>()) {
        unsigned pos = 0;
        for (Value part : cat.getParts()) {
          unsigned pw = part.getType().getIntOrFloatBitWidth();
          if (off >= pos && off + w <= pos + pw) {
            if (auto sub = matchTwoValued(part, loc, depth + 1))
              return collapse(TwoValued{
                  sub->cond, sub->cTrue.extractBits(w, off - pos),
                  sub->cFalse.extractBits(w, off - pos)});
            return std::nullopt;
          }
          pos += pw;
        }
      }
      if (auto sub = matchTwoValued(sl.getInput(), loc, depth + 1)) {
        return collapse(TwoValued{sub->cond, sub->cTrue.extractBits(w, off),
                                  sub->cFalse.extractBits(w, off)});
      }
      return std::nullopt;
    }
    if (auto ins = dyn_cast<mach::InsertOp>(def)) {
      unsigned off = ins.getOffset();
      return combine(ins.getDest(), ins.getValue(),
                     [off](const APInt &d, const APInt &s) {
                       APInt r = d;
                       r.insertBits(s, off);
                       return r;
                     });
    }
    if (auto cat = dyn_cast<mach::ConcatOp>(def)) {
      APInt tAll(w, 0), fAll(w, 0);
      Value commonCond;
      unsigned pos = 0;
      for (Value part : cat.getParts()) {
        auto sub = matchTwoValued(part, loc, depth + 1);
        if (!sub)
          return std::nullopt;
        unsigned pw = part.getType().getIntOrFloatBitWidth();
        APInt pt = sub->cTrue, pf = sub->cFalse;
        if (sub->cond) {
          if (!commonCond) {
            commonCond = sub->cond;
          } else if (!sameValue(commonCond, sub->cond)) {
            // Check inverted condition.
            auto xo = sub->cond.getDefiningOp<arith::XOrIOp>();
            APInt ck;
            bool inv = false;
            if (xo && ((matchPattern(xo.getRhs(), m_ConstantInt(&ck)) &&
                        ck.isAllOnes() && sameValue(xo.getLhs(), commonCond)) ||
                       (matchPattern(xo.getLhs(), m_ConstantInt(&ck)) &&
                        ck.isAllOnes() && sameValue(xo.getRhs(), commonCond))))
              inv = true;
            if (!inv)
              return std::nullopt;
            std::swap(pt, pf);
          }
        }
        tAll.insertBits(pt, pos);
        fAll.insertBits(pf, pos);
        pos += pw;
      }
      return collapse(TwoValued{commonCond, tAll, fAll});
    }
    if (auto andOp = dyn_cast<arith::AndIOp>(def)) {
      Value x = andOp.getLhs(), y = andOp.getRhs();
      APInt mask;
      bool hasConst = matchPattern(y, m_ConstantInt(&mask));
      if (!hasConst && matchPattern(x, m_ConstantInt(&mask))) {
        std::swap(x, y);
        hasConst = true;
      }
      if (hasConst && mask.isPowerOf2()) {
        unsigned bit = mask.logBase2();
        BitInfo bi = extractBit(x, bit);
        if (bi.known) {
          APInt val = *bi.known ? mask : APInt(w, 0);
          return TwoValued{Value(), val, val};
        }
        if (bi.sym) {
          Value cond = bi.sym;
          if (bi.inverted)
            return TwoValued{cond, APInt(w, 0), mask};
          return TwoValued{cond, mask, APInt(w, 0)};
        }
      }
      return combine(andOp.getLhs(), andOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a & b2; });
    }
    if (auto sh = dyn_cast<arith::ShRUIOp>(def)) {
      return combine(sh.getLhs(), sh.getRhs(), [w](const APInt &a, const APInt &b2) {
        uint64_t n = b2.getZExtValue();
        return n >= w ? APInt(w, 0) : a.lshr(n);
      });
    }
    if (auto sh = dyn_cast<arith::ShLIOp>(def)) {
      return combine(sh.getLhs(), sh.getRhs(), [w](const APInt &a, const APInt &b2) {
        uint64_t n = b2.getZExtValue();
        return n >= w ? APInt(w, 0) : a.shl(n);
      });
    }
    if (auto addOp = dyn_cast<arith::AddIOp>(def))
      return combine(addOp.getLhs(), addOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a + b2; });
    if (auto subOp = dyn_cast<arith::SubIOp>(def))
      return combine(subOp.getLhs(), subOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a - b2; });
    if (auto mulOp = dyn_cast<arith::MulIOp>(def))
      return combine(mulOp.getLhs(), mulOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a * b2; });
    if (auto xorOp = dyn_cast<arith::XOrIOp>(def))
      return combine(xorOp.getLhs(), xorOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a ^ b2; });
    if (auto orOp = dyn_cast<arith::OrIOp>(def)) {
      Value x = orOp.getLhs(), y = orOp.getRhs();
      if (matchPattern(x, m_ConstantInt(&k)))
        std::swap(x, y);
      if (matchPattern(y, m_ConstantInt(&k))) {
        APInt neg = ~k;
        if (neg.isPowerOf2()) {
          BitInfo bi = extractBit(x, neg.logBase2());
          APInt all1 = APInt::getAllOnes(w);
          if (bi.known) {
            APInt val = *bi.known ? all1 : k;
            return TwoValued{Value(), val, val};
          }
          if (bi.sym)
            return bi.inverted ? TwoValued{bi.sym, k, all1}
                               : TwoValued{bi.sym, all1, k};
        }
      }
      return combine(orOp.getLhs(), orOp.getRhs(),
                     [](const APInt &a, const APInt &b2) { return a | b2; });
    }
    return std::nullopt;
  }

  uint64_t lastTraced = 0;
  /// With KRAFTWERK_VM_TRACE=1: the ops that compute `lv`, which stopped the
  /// evaluation.
  static void traceValue(const char *what, const LV &lv) {
    static const bool trace = getenv("KRAFTWERK_VM_TRACE");
    if (!trace)
      return;
    static const unsigned limit =
        std::max(60, atoi(getenv("KRAFTWERK_VM_TRACE"))); // operations
    static const char *kinds[] = {"none", "value", "stack", "stack select",
                                  "memory", "return address"};
    llvm::errs() << "vm-stop " << what << ": " << kinds[lv.kind] << " "
                 << lv.off << " " << lv.off2 << "\n";
    SmallVector<Value> todo;
    DenseSet<Operation *> seen;
    if (lv.v)
      todo.push_back(lv.v);
    for (unsigned i = 0; i < todo.size() && seen.size() < limit; ++i) {
      Operation *def = todo[i].getDefiningOp();
      if (!def) {
        llvm::errs() << "vm-stop   argument " << todo[i] << "\n";
        continue;
      }
      if (!seen.insert(def).second)
        continue;
      llvm::errs() << "vm-stop   " << *def << "\n";
      for (Value v : def->getOperands())
        if (!isa<mach::MemType>(v.getType()))
          todo.push_back(v);
    }
  }
  /// With KRAFTWERK_VM_TRACE=1: an operation that made an untracked value from
  /// tracked ones, or put one on the stack.
  void traceLost(Operation &op, const DenseMap<Value, LV> &env) const {
    static const bool trace = getenv("KRAFTWERK_VM_TRACE");
    if (!trace)
      return;
    auto lost = [&](Value v) { return env.lookup(v).kind == LV::None; };
    auto st = dyn_cast<mach::StoreOp>(op);
    if (st ? !lost(st.getValue()) &&
                 !containsUntracked(env.lookup(st.getValue()).v)
           : llvm::none_of(op.getResults(), lost) ||
                 llvm::any_of(op.getOperands(), lost))
      return;
    llvm::errs() << "vm-lost " << op.getName();
    for (Value o : op.getOperands()) {
      LV lv = env.lookup(o);
      llvm::errs() << " [kind " << int(lv.kind) << " at " << lv.off;
      if (lv.kind == LV::Val)
        llvm::errs() << " " << lv.v;
      llvm::errs() << "]";
    }
    // Where the bytes of a load came from: written by nothing, the return
    // address, a stack address (or one of two), a value.
    if (auto ld = dyn_cast<mach::LoadOp>(op)) {
      LV mem = env.lookup(ld.getMem()), addr = env.lookup(ld.getAddr());
      if (mem.kind == LV::Mem && addr.kind == LV::Stack)
        for (unsigned i = 0; i < ld.getType().getIntOrFloatBitWidth() / 8; ++i) {
          auto it = mem.mem->bytes.find(addr.off + i);
          llvm::errs() << (it == mem.mem->bytes.end() ? " unwritten"
                           : it->second.retAddr       ? " return-address"
                           : it->second.stackOff      ? " stack-address"
                           : it->second.v             ? " value"
                                                      : " untracked");
        }
    }
    llvm::errs() << "\n";
  }
  // Flat mode: the call evalOp stopped at (target, state), for runTop.
  std::optional<std::pair<uint64_t, SmallVector<LV>>> pendingCall;
  bool evalOp(Operation &op, DenseMap<Value, LV> &env, Frame &frame,
              unsigned depth) {
    if (++stats.evaluated > opts.maxEvaluated) {
      // Perhaps a loop that is long before it has repeated often, or
      // branches that join again: their paths multiply.
      unrolled |= mostSplits >= 3 || splits >= 8;
      return fail("the evaluation budget ran out"), false;
    }
    Location loc = op.getLoc();
    // KRAFTWERK_VM_TRACE=1: the addresses evaluated, with the call depth, to
    // compare with a run of the code.
    static const bool trace = getenv("KRAFTWERK_VM_TRACE");
    if (trace)
      if (auto at = addrOf(loc);
          at && *at != lastTraced && !isa<arith::ConstantOp>(op)) {
        lastTraced = *at;
        llvm::errs() << "vm " << depth << " " << llvm::utohexstr(*at)
                     << (isa<mach::CallOp>(op) ? " call\n" : "\n");
      }
    auto get = [&](Value v) { return env.lookup(v); };

    if (auto ld = dyn_cast<mach::LoadOp>(op)) {
      LV mem = get(ld.getMem()), addr = get(ld.getAddr());
      if (mem.kind != LV::Mem)
        return fail("a load from an untracked memory state", &op), false;
      unsigned w = ld.getType().getIntOrFloatBitWidth();
      if (w % 8)
        return fail("a load that is not whole bytes", &op), false;
      if (addr.kind == LV::Stack && addr.scale == 1) {
        auto v = readStack(*mem.mem, addr.off, w / 8, ld.getType(), loc, &op);
        if (!v)
          return false;
        env[ld.getResult()] = *v;
        return true;
      }
      if (addr.kind == LV::StackSelect) {
        auto vt = readStack(*mem.mem, addr.off, w / 8, ld.getType(), loc, &op);
        if (!vt)
          return false;
        auto vf = readStack(*mem.mem, addr.off2, w / 8, ld.getType(), loc, &op);
        if (!vf)
          return false;
        auto merged = mergeLV(addr.v, *vt, *vf, loc);
        if (!merged)
          return blame(addr),
                 fail("a conditional stack load with unmergeable values", &op),
                 false;
        env[ld.getResult()] = *merged;
        return true;
      }
      if (addr.kind == LV::RetAddr && assume) {
        // VMProtect inspects *(uint8_t*)ret_addr for software breakpoints
        // (0xCC). Represent [entry_sp] lazily so the anti-breakpoint check
        // on ret_addr + offset can recognize it.
        Value ra = getRetAddrSym(loc);
        env[ld.getResult()] = LV::val(
            mach::LoadOp::create(b, loc, ld.getType(), mem.mem->token, ra));
        return true;
      }
      if (addr.kind != LV::Val || containsUntracked(addr.v))
        return blame(addr), traceValue("load address", addr),
               fail("a load through an untracked address", &op), false;
      if (auto a = constOf(addr)) {
        uint64_t at = a->getZExtValue();
        if (auto v = readGlobal(*mem.mem, at, w / 8, ld.getType(), loc)) {
          APInt k;
          if (w == 8 && v->kind == LV::Val &&
              matchPattern(v->v, m_ConstantInt(&k)))
            lastFetch = {at, k.getZExtValue()};
          if (w < arch->pointerBytes * 8u && v->kind == LV::Val &&
              matchPattern(v->v, m_ConstantInt(&k)))
            lastData = at;
          env[ld.getResult()] = *v;
          return true;
        }
      } else if (auto tv = matchTwoValued(addr.v, loc);
                 tv && tv->cond && !containsUntracked(tv->cond) &&
                 tv->cTrue != tv->cFalse) {
        uint64_t atT = tv->cTrue.getZExtValue();
        uint64_t atF = tv->cFalse.getZExtValue();
        if (!image.mappedBytes(atT, w / 8).empty() &&
            !image.mappedBytes(atF, w / 8).empty()) {
          if (allowSplit && diamondDepth == 0 && depth == 0 && frame.entered) {
            pendingSplit = tv->cond;
            pendingValue = addr.v;
            pendingValues = *tv;
            return false;
          }
          auto vt = readGlobal(*mem.mem, atT, w / 8, ld.getType(), loc);
          auto vf = readGlobal(*mem.mem, atF, w / 8, ld.getType(), loc);
          if (vt && vf) {
            if (auto merged = mergeLV(tv->cond, *vt, *vf, loc)) {
              env[ld.getResult()] = *merged;
              return true;
            }
          }
        }
      }
      if (usesStackBits(addr.v))
        return blame(addr), traceValue("load address", addr),
               fail("a load through an untracked address", &op), false;
      if (diamondDepth > 0 && !mem.mem->pendingStores.empty())
        return false;
      Value loadTok = mem.mem->token;
      if (minMaterializedStackOff != INT64_MAX &&
          exprUsesValue(addr.v, entrySp)) {
        bool dummy = false;
        loadTok = flushStackToMem(*mem.mem, minMaterializedStackOff, loadTok,
                                  loc, dummy);
      }
      env[ld.getResult()] =
          LV::val(mach::LoadOp::create(b, loc, ld.getType(), loadTok, addr.v));
      return true;
    }
    if (auto st = dyn_cast<mach::StoreOp>(op)) {
      LV mem = get(st.getMem()), addr = get(st.getAddr()),
         val = get(st.getValue());
      if (mem.kind != LV::Mem)
        return fail("a store to an untracked memory state", &op), false;
      // One of two stack slots: each path stores to its own.
      if (addr.kind == LV::StackSelect && addr.v && !containsUntracked(addr.v) &&
          allowSplit && diamondDepth == 0 && depth == 0 && frame.entered) {
        pendingSplit = addr.v;
        pendingValue = Value();
        return false;
      }
      if (addr.kind != LV::Stack &&
          (val.kind == LV::Stack ||
           (val.kind == LV::Val && usesStackBits(val.v))))
        return traceValue("store address", addr), traceValue("stored value", val),
               fail("a stack address escapes into memory", &op), false;
      if (addr.kind != LV::Stack &&
          (val.kind != LV::Val || containsUntracked(val.v)))
        return traceValue("stored value", val), traceValue("store address", addr),
               fail("a store of an untracked value", &op), false;
      if (val.kind == LV::Mem)
        return fail("a store of a memory state", &op), false;
      unsigned w = st.getValue().getType().getIntOrFloatBitWidth();
      if (w % 8)
        return fail("a store that is not whole bytes", &op), false;
      // The state before the store is usually not needed again: write in place.
      if (auto it = env.find(st.getMem());
          diamondDepth == 0 && it != env.end() && st.getMem().hasOneUse())
        it->second = LV();
      auto next = mem.mem.use_count() == 1
                      ? std::const_pointer_cast<Memory>(mem.mem)
                      : std::make_shared<Memory>(*mem.mem);
      if (addr.kind == LV::Stack && addr.scale == 1) {
        for (unsigned i = 0; i < w / 8; ++i)
          next->bytes[addr.off + i] =
              val.kind == LV::Val       ? stackByteOf(val.v, i)
              : val.kind == LV::Stack   ? Byte{Value(), val.off, 0, val.scale, i, false}
              : val.kind == LV::StackSelect
                  ? Byte{val.v, val.off, val.off2, 2, i, false}
              : val.kind == LV::RetAddr ? Byte{Value(), std::nullopt, 0, 0, i, true}
                                        : Byte{};
      } else if (addr.kind == LV::Val && !containsUntracked(addr.v) &&
                 !usesStackBits(addr.v)) {
        bool writesStack = (minMaterializedStackOff != INT64_MAX &&
                            exprUsesValue(addr.v, entrySp));
        if (diamondDepth > 0) {
          if (writesStack)
            return false;
          next->pendingStores.push_back(PendingStore{addr.v, val.v, loc});
        } else {
          if (writesStack) {
            bool dummy = false;
            next->token = flushStackToMem(*next, minMaterializedStackOff,
                                          next->token, loc, dummy);
            next->stackEscaped = true;
            next->escapedFloor =
                std::min(next->escapedFloor, minMaterializedStackOff);
            for (auto it = next->bytes.lower_bound(minMaterializedStackOff);
                 it != next->bytes.end();) {
              if (!it->second.retAddr)
                it = next->bytes.erase(it);
              else
                ++it;
            }
          }
          next->token = mach::StoreOp::create(b, loc, next->token.getType(),
                                              val.v, next->token, addr.v);
        }
        if (auto a = constOf(addr)) {
          for (unsigned i = 0; i < w / 8; ++i)
            next->globals[a->getZExtValue() + i] =
                Byte{val.v, std::nullopt, 0, 0, i, false};
        } else {
          // It may have written any global: what was stored is no longer
          // known, and initial values can no longer be assumed.
          next->globals.clear();
          next->unknownStore = true;
        }
      } else {
        return blame(addr), traceValue("store address", addr),
               fail("a store through an untracked address", &op), false;
      }
      env[st.getResult()] = LV::memory(next);
      return true;
    }
    if (auto call = dyn_cast<mach::CallOp>(op)) {
      if (diamondDepth > 0)
        return false;
      LV tgtLV = get(call.getTarget());
      // External import call (IAT load or import thunk).
      if (auto imp = matchImportTarget(tgtLV)) {
        SmallVector<LV> args;
        for (Value a : call.getArgs())
          args.push_back(get(a));
        auto res = emitExternalCall(loc, *imp, args, call.getResultTypes());
        if (!res)
          return false;
        for (auto [r, lv] : llvm::zip(call.getResults(), *res))
          env[r] = lv;
        return true;
      }
      auto t = constOf(tgtLV);
      if (!t)
        return fail("an indirect call", &op), false;
      uint64_t calleeAddr = t->getZExtValue();
      // A direct call outside the VM to another known function in the binary
      // (after we already devirtualized a VM run, and not a previously-seen
      // interpreter callee) is a real function call — emit `mach.call` rather
      // than trying to symbolically inline the callee's entire body.
      if (!frame.entered && calleeAddr != rootEntry && stats.interpreters > 0 &&
          !interpreterCallees.count(calleeAddr)) {
        const auto &funcs = image.functions();
        if (std::binary_search(funcs.begin(), funcs.end(), calleeAddr)) {
          std::string name =
              image.symbolAt(calleeAddr)
                  .value_or(llvm::formatv("sub_{0:x-}", calleeAddr).str());
          ImportTarget localImp{tgtLV.v, std::move(name), calleeAddr, {}};
          SmallVector<LV> args;
          for (Value a : call.getArgs())
            args.push_back(get(a));
          auto res =
              emitExternalCall(loc, localImp, args, call.getResultTypes());
          if (!res)
            return false;
          for (auto [r, lv] : llvm::zip(call.getResults(), *res))
            env[r] = lv;
          return true;
        }
      }
      if (flat && depth == 0) {
        SmallVector<LV> state;
        for (Value a : call.getArgs())
          state.push_back(get(a));
        pendingCall = {calleeAddr, std::move(state)};
        return false;
      }
      if (depth + 1 > opts.maxDepth)
        return fail("calls nested too deep", &op), false;
      auto callee = liftCallee(calleeAddr);
      if (!callee)
        return fail(llvm::formatv("a call to {0:x} that cannot be lifted",
                                  calleeAddr)
                        .str(),
                    &op),
               false;
      SmallVector<LV> args;
      for (Value a : call.getArgs())
        args.push_back(get(a));
      unsigned beforeInterps = stats.interpreters;
      auto res = run(*callee, args, depth + 1, calleeAddr);
      if (!res)
        return false;
      if (stats.interpreters > beforeInterps)
        interpreterCallees.insert(calleeAddr);
      if (res->size() != call.getNumResults())
        return fail("a callee with another state shape", &op), false;
      for (auto [r, lv] : llvm::zip(call.getResults(), *res))
        env[r] = lv;
      return true;
    }
    if (auto opq = dyn_cast<mach::OpaqueOp>(op)) {
      if (diamondDepth > 0)
        return false;
      // Under assumptions, environment queries like `rdtsc` (used by VMProtect
      // to select a random CRC integrity-check table entry) can be fixed to a
      // concrete sample value (recorded in stats.envAssumptions).
      if (assume && opq.getKind() == "rdtsc" && opq.getNumOperands() == 0) {
        env[opq.getResult()] = LV::val(constant(APInt(64, 0), loc));
        ++assumedRdtsc;
        return true;
      }
      if (assume && opq.getKind() == "cpuid" && opq.getNumOperands() >= 1 &&
          opq.getType().isInteger(128)) {
        if (auto leaf = constOf(get(opq.getOperand(0)))) {
          uint32_t l = uint32_t(leaf->getZExtValue());
          if (auto regs = image.cpuidFor(l)) {
            APInt v(128, 0);
            for (unsigned i = 0; i < 4; ++i)
              v.insertBits(APInt(32, (*regs)[i]), i * 32);
            env[opq.getResult()] = LV::val(constant(v, loc));
            assumedCpuid.insert(l);
            return true;
          }
        }
      }
      SmallVector<Value> operands;
      for (Value v : opq.getOperands()) {
        LV lv = get(v);
        if (lv.kind != LV::Val || containsUntracked(lv.v))
          return fail("an opaque operation with untracked operand", &op), false;
        operands.push_back(lv.v);
      }
      auto c = mach::OpaqueOp::create(b, loc, opq.getType(), opq.getKind(),
                                      operands);
      env[opq.getResult()] = LV::val(c.getResult());
      return true;
    }
    if (op.getNumRegions() || !isMemoryEffectFree(&op))
      return fail(("an operation it does not evaluate: " +
                   op.getName().getStringRef())
                      .str(),
                  &op),
             false;

    // arith.select: constant condition picks the arm even for Stack/Mem/None.
    if (auto sel = dyn_cast<arith::SelectOp>(op)) {
      LV c = get(sel.getCondition());
      LV tv = get(sel.getTrueValue());
      LV fv = get(sel.getFalseValue());
      if (auto ck = constOf(c)) {
        env[sel.getResult()] = ck->isZero() ? fv : tv;
        return true;
      }
      if (equalLV(tv, fv)) {
        env[sel.getResult()] = tv;
        return true;
      }
      if (c.kind != LV::Val || containsUntracked(c.v)) {
        env[sel.getResult()] = LV();
        return true;
      }
      if (tv.kind == LV::Val && fv.kind == LV::Val &&
          !containsUntracked(tv.v) && !containsUntracked(fv.v)) {
        env[sel.getResult()] =
            LV::val(arith::SelectOp::create(b, loc, c.v, tv.v, fv.v));
        return true;
      }
      env[sel.getResult()] = LV();
      return true;
    }

    // mach.insert: preserve known bits even when the untouched base (or
    // inserted part) is untracked (e.g. junk `movw %sp, %ax; movb (%rsi), %al`).
    if (auto ins = dyn_cast<mach::InsertOp>(op)) {
      LV val = get(ins.getValue());
      LV dst = get(ins.getDest());
      if (dst.kind == LV::Stack && dst.scale == 1 && val.kind == LV::Val &&
          ins.getOffset() == 0)
        if (auto off = alignedPart(val.v, dst.off))
          return env[ins.getResult()] = LV::stack(*off), true;
      // The rest of a register that held a stack address: the address's bits.
      if (val.kind == LV::Stack)
        val = LV::val(stackBits(val.off, val.scale, loc));
      if (dst.kind == LV::Stack)
        dst = LV::val(stackBits(dst.off, dst.scale, loc));
      if ((val.kind == LV::Val && dst.kind != LV::Val) ||
          (val.kind != LV::Val && dst.kind == LV::Val)) {
        Value vv = val.kind == LV::Val
                       ? val.v
                       : makeUntrackedUndef(ins.getValue().getType(), loc);
        Value dv = dst.kind == LV::Val
                       ? dst.v
                       : makeUntrackedUndef(ins.getDest().getType(), loc);
        Operation *c =
            mach::InsertOp::create(b, loc, ins.getType(), vv, dv, ins.getOffset());
        env[ins.getResult()] = LV::val(c->getResult(0));
        return true;
      }
    }

    // RetAddr + anti-breakpoint offset: `ret_addr + (*ret_addr == 0xCC ? 2 : 0)`
    // stays `LV::RetAddr` under assumptions (no software breakpoint on caller).
    if (isa<arith::AddIOp>(op) && assume) {
      LV lhs = get(op.getOperand(0)), rhs = get(op.getOperand(1));
      if (rhs.kind == LV::RetAddr)
        std::swap(lhs, rhs);
      if (lhs.kind == LV::RetAddr && rhs.kind == LV::Val &&
          !containsUntracked(rhs.v)) {
        if (auto c = constOf(rhs); c && c->isZero())
          return env[op.getResult(0)] = LV::retAddr(), true;
        if (auto tv = matchTwoValued(rhs.v, loc)) {
          if ((tv->cTrue.isZero() || tv->cFalse.isZero()) &&
              (!tv->cond || (retAddrSym && exprReadsAddr(tv->cond, retAddrSym)))) {
            assumedNoBreakpoints.insert("return address");
            return env[op.getResult(0)] = LV::retAddr(), true;
          }
        }
      }
    }

    // One of two stack slots, moved by a constant.
    if (isa<arith::AddIOp, arith::SubIOp>(op)) {
      LV lhs = get(op.getOperand(0)), rhs = get(op.getOperand(1));
      if (isa<arith::AddIOp>(op) && rhs.kind == LV::StackSelect)
        std::swap(lhs, rhs);
      if (auto c = constOf(rhs); c && lhs.kind == LV::StackSelect) {
        uint64_t by = uint64_t(c->getSExtValue());
        if (isa<arith::SubIOp>(op))
          by = -by;
        return env[op.getResult(0)] =
                   LV::stackSelect(lhs.v, int64_t(uint64_t(lhs.off) + by),
                                   int64_t(uint64_t(lhs.off2) + by)),
               true;
      }
    }

    // Stack addresses (scale * entry_sp + off, scale in {+1, -1}): closed
    // under +c, -c, c-x, ~x, x&x, x|x, x^x, x-y (same scale), x+y (opposite
    // scale), and alignment masks. This lets VMProtect's NOR-based subtraction
    // (~((~sp) + c) == sp - c) stay exact.
    bool anyStack = llvm::any_of(op.getOperands(), [&](Value v) {
      return get(v).kind == LV::Stack;
    });
    if (anyStack) {
      auto lhs = get(op.getOperand(0));
      auto rhs = op.getNumOperands() > 1 ? get(op.getOperand(1)) : LV();
      if (isa<arith::AddIOp>(op)) {
        if (lhs.kind == LV::Stack && constOf(rhs))
          return env[op.getResult(0)] = LV::stack(
                     int64_t(uint64_t(lhs.off) +
                             uint64_t(constOf(rhs)->getSExtValue())),
                     lhs.scale),
                 true;
        if (rhs.kind == LV::Stack && constOf(lhs))
          return env[op.getResult(0)] = LV::stack(
                     int64_t(uint64_t(rhs.off) +
                             uint64_t(constOf(lhs)->getSExtValue())),
                     rhs.scale),
                 true;
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == -rhs.scale)
          return env[op.getResult(0)] = LV::val(constant(
                     APInt(op.getResult(0).getType().getIntOrFloatBitWidth(),
                           uint64_t(lhs.off) + uint64_t(rhs.off)),
                     loc)),
                 true;
        // Stack + two-valued offset (e.g. VMProtect vSelect / vJmp:
        // (sp + base) + ((rflags & bit) >> shift)).
        auto addTwoVal = [&](const LV &s, const LV &valLV) -> bool {
          if (s.scale != 1 || valLV.kind != LV::Val ||
              containsUntracked(valLV.v))
            return false;
          auto tv = matchTwoValued(valLV.v, loc);
          if (!tv)
            return false;
          int64_t tOff = int64_t(uint64_t(s.off) + uint64_t(tv->cTrue.getSExtValue()));
          int64_t fOff = int64_t(uint64_t(s.off) + uint64_t(tv->cFalse.getSExtValue()));
          if (!tv->cond || tOff == fOff)
            env[op.getResult(0)] = LV::stack(fOff, 1);
          else
            env[op.getResult(0)] = LV::stackSelect(tv->cond, tOff, fOff);
          return true;
        };
        if (lhs.kind == LV::Stack && addTwoVal(lhs, rhs))
          return true;
        if (rhs.kind == LV::Stack && addTwoVal(rhs, lhs))
          return true;
        // Stack + dynamic value (e.g. indexing a local stack buffer `&buf[i]`):
        // materialize `(entry_sp + off) + idx` as an SSA value and record the
        // floor so loads/stores through it flush tracked stack slots soundly.
        auto addDynamic = [&](const LV &s, const LV &valLV) -> bool {
          if (s.scale != 1 || valLV.kind != LV::Val ||
              containsUntracked(valLV.v) ||
              op.getResult(0).getType().getIntOrFloatBitWidth() !=
                  arch->pointerBytes * 8)
            return false;
          minMaterializedStackOff = std::min(minMaterializedStackOff, s.off);
          Value base = materializeStackAddr(s.off, 1, loc);
          env[op.getResult(0)] =
              LV::val(arith::AddIOp::create(b, loc, base, valLV.v));
          return true;
        };
        if (lhs.kind == LV::Stack && addDynamic(lhs, rhs))
          return true;
        if (rhs.kind == LV::Stack && addDynamic(rhs, lhs))
          return true;
      }
      if (isa<arith::SubIOp>(op)) {
        if (lhs.kind == LV::Stack && constOf(rhs))
          return env[op.getResult(0)] = LV::stack(
                     int64_t(uint64_t(lhs.off) - constOf(rhs)->getZExtValue()),
                     lhs.scale),
                 true;
        if (constOf(lhs) && rhs.kind == LV::Stack)
          return env[op.getResult(0)] = LV::stack(
                     int64_t(constOf(lhs)->getZExtValue() - uint64_t(rhs.off)),
                     int8_t(-rhs.scale)),
                 true;
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == rhs.scale)
          return env[op.getResult(0)] = LV::val(constant(
                     APInt(op.getResult(0).getType().getIntOrFloatBitWidth(),
                           uint64_t(lhs.off) - uint64_t(rhs.off)),
                     loc)),
                 true;
        if (lhs.kind == LV::Stack && lhs.scale == 1 && rhs.kind == LV::Val &&
            !containsUntracked(rhs.v) &&
            op.getResult(0).getType().getIntOrFloatBitWidth() ==
                arch->pointerBytes * 8) {
          minMaterializedStackOff = std::min(minMaterializedStackOff, lhs.off);
          Value base = materializeStackAddr(lhs.off, 1, loc);
          env[op.getResult(0)] =
              LV::val(arith::SubIOp::create(b, loc, base, rhs.v));
          return true;
        }
      }
      if (isa<arith::XOrIOp>(op)) {
        auto applyXor = [&](const LV &s, const APInt &k) -> bool {
          if (k.isZero()) {
            env[op.getResult(0)] = s;
            return true;
          }
          if (k.isAllOnes()) {
            // ~(scale * sp + off) = -scale * sp + (-off - 1)
            env[op.getResult(0)] =
                LV::stack(int64_t(~uint64_t(s.off)), int8_t(-s.scale));
            return true;
          }
          return false;
        };
        if (lhs.kind == LV::Stack && constOf(rhs) && applyXor(lhs, *constOf(rhs)))
          return true;
        if (rhs.kind == LV::Stack && constOf(lhs) && applyXor(rhs, *constOf(lhs)))
          return true;
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == rhs.scale && lhs.off == rhs.off)
          return env[op.getResult(0)] = LV::val(constant(
                     APInt(op.getResult(0).getType().getIntOrFloatBitWidth(), 0),
                     loc)),
                 true;
      }
      if (isa<arith::AndIOp>(op)) {
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == rhs.scale && lhs.off == rhs.off)
          return env[op.getResult(0)] = lhs, true;
        // Stack alignment: (entry_sp + off) & -align under ABI entry alignment.
        const unsigned align = entryAlignment().first;
        const int64_t bias = entryAlignment().second;
        auto applyMask = [&](const LV &s, const APInt &mask) -> bool {
          if (mask.isZero()) {
            env[op.getResult(0)] = LV::val(constant(mask, loc));
            return true;
          }
          if (mask.isAllOnes()) {
            env[op.getResult(0)] = s;
            return true;
          }
          if (s.scale != 1)
            return false;
          int64_t k = mask.getSExtValue();
          if (align && k < 0 && uint64_t(-k) <= align &&
              (uint64_t(-k) & (uint64_t(-k) - 1)) == 0) {
            env[op.getResult(0)] = LV::stack(((bias + s.off) & k) - bias);
            return true;
          }
          return false;
        };
        if (lhs.kind == LV::Stack && constOf(rhs) &&
            applyMask(lhs, *constOf(rhs)))
          return true;
        if (rhs.kind == LV::Stack && constOf(lhs) &&
            applyMask(rhs, *constOf(lhs)))
          return true;
      }
      if (isa<arith::OrIOp>(op)) {
        if (lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
            lhs.scale == rhs.scale && lhs.off == rhs.off)
          return env[op.getResult(0)] = lhs, true;
        auto applyOr = [&](const LV &s, const APInt &k) -> bool {
          if (k.isZero()) {
            env[op.getResult(0)] = s;
            return true;
          }
          if (k.isAllOnes()) {
            env[op.getResult(0)] = LV::val(constant(k, loc));
            return true;
          }
          return false;
        };
        if (lhs.kind == LV::Stack && constOf(rhs) && applyOr(lhs, *constOf(rhs)))
          return true;
        if (rhs.kind == LV::Stack && constOf(lhs) && applyOr(rhs, *constOf(lhs)))
          return true;
      }
      if (isa<arith::ShLIOp, arith::ShRUIOp, arith::ShRSIOp>(op)) {
        if (lhs.kind == LV::Stack && constOf(rhs) && constOf(rhs)->isZero())
          return env[op.getResult(0)] = lhs, true;
      }
      if (auto cmp = dyn_cast<arith::CmpIOp>(op);
          cmp && lhs.kind == LV::Stack && rhs.kind == LV::Stack &&
          lhs.scale == 1 && rhs.scale == 1) {
        int64_t x = lhs.off, y = rhs.off;
        bool r = false;
        switch (cmp.getPredicate()) {
        case arith::CmpIPredicate::eq: r = x == y; break;
        case arith::CmpIPredicate::ne: r = x != y; break;
        case arith::CmpIPredicate::slt: case arith::CmpIPredicate::ult: r = x < y; break;
        case arith::CmpIPredicate::sle: case arith::CmpIPredicate::ule: r = x <= y; break;
        case arith::CmpIPredicate::sgt: case arith::CmpIPredicate::ugt: r = x > y; break;
        case arith::CmpIPredicate::sge: case arith::CmpIPredicate::uge: r = x >= y; break;
        }
        return env[op.getResult(0)] = LV::val(constant(APInt(1, r), loc)), true;
      }
      // Otherwise compute with the bits of the address.
      bool known = llvm::all_of(op.getOperands(), [&](Value v) {
        LV lv = get(v);
        return lv.kind == LV::Stack ||
               (lv.kind == LV::Val && !containsUntracked(lv.v));
      });
      if (!known) {
        // Flags of stack pointer arithmetic: represent as untracked i1 undefs so
        // bit-exact operations on RFLAGS (e.g. pushfq + checking TF/bit 8 = 0)
        // preserve the known constant bits while keeping the unknown flag bits
        // untracked.
        if ((op.getName().getStringRef() == "mach.flag" ||
             isa<arith::CmpIOp>(op)) &&
            op.getNumResults() == 1 && op.getResult(0).getType().isInteger(1)) {
          env[op.getResult(0)] =
              LV::val(makeUntrackedUndef(op.getResult(0).getType(), loc));
          return true;
        }
        // Untracked: fine while nothing uses it; a use that matters stops the
        // evaluation.
        for (Value r : op.getResults())
          env[r] = LV();
        return true;
      }
    }

    // Everything else: the operation on the emitted operands, folded.
    IRMapping map;
    for (Value v : op.getOperands()) {
      LV lv = get(v);
      if (lv.kind == LV::None || lv.kind == LV::RetAddr) {
        for (Value r : op.getResults())
          env[r] = LV();
        return true;
      }
      if (lv.kind == LV::Stack)
        lv = LV::val(stackBits(lv.off, lv.scale, loc));
      if (lv.kind == LV::StackSelect && lv.v && !containsUntracked(lv.v))
        lv = LV::val(passed(lv, loc));
      if (lv.kind != LV::Val)
        return fail("an operand that is not a value", &op), false;
      map.map(v, lv.v);
    }

    // Algebraic & known-bits folds that MLIR's single-op fold() misses
    // (crucial for VMProtect's NOR-based NOT (~x & ~x -> ~x), double-NOT
    // (~(~x) -> x), self-complement (~x & x -> 0), packed-32-bit NOR slices
    // through concat, and single-bit RFLAGS extraction avoiding undef AF).
    auto isBitwiseNotOf = [&](Value a, Value b2) -> bool {
      auto check = [&](Value x, Value y) -> bool {
        auto xo = x.getDefiningOp<arith::XOrIOp>();
        if (!xo)
          return false;
        APInt k;
        if (matchPattern(xo.getRhs(), m_ConstantInt(&k)) && k.isAllOnes() &&
            sameValue(xo.getLhs(), y))
          return true;
        if (matchPattern(xo.getLhs(), m_ConstantInt(&k)) && k.isAllOnes() &&
            sameValue(xo.getRhs(), y))
          return true;
        return false;
      };
      return check(a, b2) || check(b2, a);
    };

    // Shifts of 0 always produce 0 (x86 semantics guard shift amounts < width).
    if (isa<arith::ShLIOp, arith::ShRUIOp, arith::ShRSIOp>(op)) {
      Value a = map.lookup(op.getOperand(0));
      APInt ka;
      if (matchPattern(a, m_ConstantInt(&ka)) && ka.isZero())
        return env[op.getResult(0)] = LV::val(a), true;
    }

    if (auto sl = dyn_cast<mach::SliceOp>(op)) {
      Value in = map.lookup(sl.getInput());
      unsigned off = sl.getOffset();
      unsigned w = sl.getType().getIntOrFloatBitWidth();
      // Through partial register writes to what is there.
      Value from = partOf(in, off, w);
      APInt pk;
      if (matchPattern(from, m_ConstantInt(&pk)))
        return env[sl.getResult()] =
                   LV::val(constant(pk.extractBits(w, off), loc)),
               true;
      if (from != in || off != sl.getOffset()) {
        if (from.getType() == sl.getType())
          return env[sl.getResult()] = LV::val(from), true;
        return env[sl.getResult()] = LV::val(mach::SliceOp::create(
                   b, loc, sl.getType(), from, off)),
               true;
      }
    }

    if (auto tr = dyn_cast<arith::TruncIOp>(op)) {
      Value in = map.lookup(tr.getIn());
      unsigned dstW = tr.getType().getIntOrFloatBitWidth();
      // Peel optional `shrui(x, constBitOff)` + `xor(x, -1)` over `mach.concat`.
      unsigned bitOff = 0;
      bool inv = false;
      Value cur = in;
      if (auto sh = cur.getDefiningOp<arith::ShRUIOp>()) {
        APInt k;
        if (matchPattern(sh.getRhs(), m_ConstantInt(&k)) &&
            k.getZExtValue() < 128) {
          bitOff = unsigned(k.getZExtValue());
          cur = sh.getLhs();
        }
      }
      if (auto xo = cur.getDefiningOp<arith::XOrIOp>()) {
        APInt k;
        if (matchPattern(xo.getRhs(), m_ConstantInt(&k)) && k.isAllOnes()) {
          inv = true;
          cur = xo.getLhs();
        } else if (matchPattern(xo.getLhs(), m_ConstantInt(&k)) &&
                   k.isAllOnes()) {
          inv = true;
          cur = xo.getRhs();
        }
      }
      if (auto cat = cur.getDefiningOp<mach::ConcatOp>()) {
        unsigned po = 0;
        for (Value part : cat.getParts()) {
          unsigned pw = part.getType().getIntOrFloatBitWidth();
          if (bitOff == po && dstW == pw) {
            Value res = part;
            if (inv) {
              APInt rk;
              if (matchPattern(res, m_ConstantInt(&rk)))
                res = constant(~rk, loc);
              else
                res = arith::XOrIOp::create(
                    b, loc, res, constant(APInt::getAllOnes(dstW), loc));
            }
            return env[tr.getResult()] = LV::val(res), true;
          }
          po += pw;
        }
      }
    }

    if (isa<arith::AndIOp>(op)) {
      Value a = map.lookup(op.getOperand(0)), b2 = map.lookup(op.getOperand(1));
      if (sameValue(a, b2))
        return env[op.getResult(0)] = LV::val(a), true;
      if (isBitwiseNotOf(a, b2)) {
        unsigned w = op.getResult(0).getType().getIntOrFloatBitWidth();
        return env[op.getResult(0)] = LV::val(constant(APInt(w, 0), loc)), true;
      }
      APInt mask;
      Value x = a;
      bool hasMask = matchPattern(b2, m_ConstantInt(&mask));
      if (!hasMask && matchPattern(a, m_ConstantInt(&mask))) {
        x = b2;
        hasMask = true;
      }
      if (hasMask && mask.isPowerOf2()) {
        unsigned bit = mask.logBase2();
        BitInfo bi = extractBit(x, bit);
        if (bi.known) {
          APInt val = *bi.known ? mask : APInt(mask.getBitWidth(), 0);
          return env[op.getResult(0)] = LV::val(constant(val, loc)), true;
        }
        if (bi.sym && !isBitItself(bi, x)) {
          Value bitVal = bi.sym;
          if (bi.inverted)
            bitVal = arith::XOrIOp::create(b, loc, bitVal,
                                           constant(APInt(1, 1), loc));
          Value ext = arith::ExtUIOp::create(
              b, loc, op.getResult(0).getType(), bitVal);
          if (bit > 0)
            ext = arith::ShLIOp::create(
                b, loc, ext, constant(APInt(mask.getBitWidth(), bit), loc));
          return env[op.getResult(0)] = LV::val(ext), true;
        }
      }
      if (hasMask && mask.popcount() <= 16) {
        APInt res(mask.getBitWidth(), 0);
        bool allKnown = true;
        APInt rem = mask;
        while (!rem.isZero()) {
          unsigned bit = rem.countr_zero();
          rem.clearBit(bit);
          BitInfo bi = extractBit(x, bit);
          if (!bi.known) {
            allKnown = false;
            break;
          }
          if (*bi.known)
            res.setBit(bit);
        }
        if (allKnown)
          return env[op.getResult(0)] = LV::val(constant(res, loc)), true;
      }
    } else if (isa<arith::OrIOp>(op)) {
      Value a = map.lookup(op.getOperand(0)), b2 = map.lookup(op.getOperand(1));
      if (sameValue(a, b2))
        return env[op.getResult(0)] = LV::val(a), true;
      if (isBitwiseNotOf(a, b2)) {
        unsigned w = op.getResult(0).getType().getIntOrFloatBitWidth();
        return env[op.getResult(0)] =
                   LV::val(constant(APInt::getAllOnes(w), loc)),
               true;
      }
      APInt mask;
      Value x = a;
      bool hasMask = matchPattern(b2, m_ConstantInt(&mask));
      if (!hasMask && matchPattern(a, m_ConstantInt(&mask))) {
        x = b2;
        hasMask = true;
      }
      if (hasMask) {
        APInt zeros = ~mask;
        if (zeros.isPowerOf2()) {
          unsigned bit = zeros.logBase2();
          BitInfo bi = extractBit(x, bit);
          if (bi.known) {
            APInt val = *bi.known ? APInt::getAllOnes(mask.getBitWidth()) : mask;
            return env[op.getResult(0)] = LV::val(constant(val, loc)), true;
          }
          if (bi.sym && !isBitItself(bi, x)) {
            Value bitVal = bi.sym;
            if (bi.inverted)
              bitVal = arith::XOrIOp::create(b, loc, bitVal,
                                             constant(APInt(1, 1), loc));
            Value ext = arith::ExtUIOp::create(
                b, loc, op.getResult(0).getType(), bitVal);
            if (bit > 0)
              ext = arith::ShLIOp::create(
                  b, loc, ext, constant(APInt(mask.getBitWidth(), bit), loc));
            return env[op.getResult(0)] =
                       LV::val(arith::OrIOp::create(b, loc, ext,
                                                    constant(mask, loc))),
                   true;
          }
        }
        if (zeros.popcount() <= 16) {
          APInt res = mask;
          bool allKnown = true;
          APInt rem = zeros;
          while (!rem.isZero()) {
            unsigned bit = rem.countr_zero();
            rem.clearBit(bit);
            BitInfo bi = extractBit(x, bit);
            if (!bi.known) {
              allKnown = false;
              break;
            }
            if (*bi.known)
              res.setBit(bit);
          }
          if (allKnown)
            return env[op.getResult(0)] = LV::val(constant(res, loc)), true;
        }
      }
    } else if (isa<arith::XOrIOp>(op)) {
      Value a = map.lookup(op.getOperand(0)), b2 = map.lookup(op.getOperand(1));
      if (sameValue(a, b2)) {
        unsigned w = op.getResult(0).getType().getIntOrFloatBitWidth();
        return env[op.getResult(0)] = LV::val(constant(APInt(w, 0), loc)), true;
      }
      APInt k1, k2;
      auto peelXor = [&](Value x, const APInt &k) -> std::optional<Value> {
        auto inner = x.getDefiningOp<arith::XOrIOp>();
        if (!inner)
          return std::nullopt;
        Value ix = inner.getLhs(), iy = inner.getRhs();
        if (matchPattern(ix, m_ConstantInt(&k1)))
          std::swap(ix, iy);
        if (!matchPattern(iy, m_ConstantInt(&k1)))
          return std::nullopt;
        APInt comb = k1 ^ k;
        if (comb.isZero())
          return ix;
        APInt ixk;
        if (matchPattern(ix, m_ConstantInt(&ixk)))
          return constant(ixk ^ comb, loc);
        return Value(arith::XOrIOp::create(b, loc, ix, constant(comb, loc)));
      };
      if (matchPattern(b2, m_ConstantInt(&k2))) {
        if (auto r = peelXor(a, k2))
          return env[op.getResult(0)] = LV::val(*r), true;
      } else if (matchPattern(a, m_ConstantInt(&k2))) {
        if (auto r = peelXor(b2, k2))
          return env[op.getResult(0)] = LV::val(*r), true;
      }
    }

    Operation *c = b.clone(op, map);
    for (unsigned round = 0; round < 8; ++round) {
      SmallVector<OpFoldResult> folded;
      if (failed(c->fold(folded)))
        break;
      if (folded.empty())
        continue; // changed in place (a constant moved to the right)
      if (folded.size() != c->getNumResults())
        break;
      bool inPlace = false;
      for (auto [fr, r] : llvm::zip(folded, c->getResults()))
        if (auto v = dyn_cast<Value>(fr); v == r)
          inPlace = true;
      if (inPlace)
        continue; // folded in-place: keep `c` alive and try folding again
      SmallVector<Value> vals;
      bool ok = true;
      for (auto [fr, r] : llvm::zip(folded, c->getResults())) {
        if (auto v = dyn_cast<Value>(fr)) {
          vals.push_back(v);
          continue;
        }
        auto attr = dyn_cast<IntegerAttr>(cast<Attribute>(fr));
        if (!attr || !isa<IntegerType>(r.getType())) {
          ok = false;
          break;
        }
        vals.push_back(arith::ConstantOp::create(
            b, loc, r.getType(),
            b.getIntegerAttr(r.getType(), attr.getValue().zextOrTrunc(
                                              r.getType().getIntOrFloatBitWidth()))));
      }
      if (ok) {
        for (auto [orig, v] : llvm::zip(op.getResults(), vals))
          env[orig] = untrackedUndefs.contains(v) ? LV() : LV::val(v);
        c->erase();
        return true;
      }
      break;
    }
    for (auto [orig, r] : llvm::zip(op.getResults(), c->getResults()))
      env[orig] = LV::val(r);
    return true;
  }

  /// Whether the byte of the stack at entry sp + `off`, of which `m` has
  /// nothing, was not written since the function was entered.
  bool neverWritten(const Memory &m, int64_t off) const {
    return off < int64_t(arch->pointerBytes) && !m.externalCall &&
           !m.stackEscaped;
  }
  /// A byte `m` has nothing of that readStack has a value for.
  bool readable(const Memory &m, int64_t off) const {
    return inMemory(m, off) || neverWritten(m, off);
  }
  /// Its value before any store to it.
  std::map<int64_t, Value> unwrittenBytes;
  Value unwritten(int64_t off, Location loc) {
    Value &v = unwrittenBytes[off];
    if (!v) {
      OpBuilder::InsertionGuard g(b);
      b.setInsertionPointToStart(entrySp.getParentBlock());
      v = mach::UndefOp::create(b, loc, b.getI8Type());
    }
    return v;
  }

  /// `n` bytes of the stack at entry sp + `off`, rebuilt from the values
  /// the stores left there (slices of them, concatenated low bytes first).
  /// For bytes in the caller's frame (`off >= pointerBytes`) or bytes that
  /// escaped into an external call (`m.stackEscaped && off >= m.escapedFloor`),
  /// missing bytes are loaded directly from `m.token`.
  std::optional<LV> readStack(const Memory &m, int64_t off, unsigned n,
                              Type type, Location loc, Operation *at) {
    auto canLoadFromToken = [&](int64_t o) {
      return o >= int64_t(arch->pointerBytes) ||
             (m.stackEscaped && o >= m.escapedFloor);
    };
    bool anyPresent = false;
    bool allCanLoad = true;
    for (unsigned i = 0; i < n; ++i) {
      int64_t o = off + int64_t(i);
      if (m.bytes.count(o))
        anyPresent = true;
      else if (!canLoadFromToken(o))
        allCanLoad = false;
    }
    if (!anyPresent && allCanLoad) {
      if (diamondDepth > 0 && !m.pendingStores.empty())
        return std::nullopt;
      Value addr = materializeStackAddr(off, 1, loc);
      return LV::val(mach::LoadOp::create(b, loc, type, m.token, addr));
    }
    SmallVector<Byte> raw;
    for (unsigned i = 0; i < n; ++i) {
      int64_t o = off + int64_t(i);
      auto it = m.bytes.find(o);
      if (it == m.bytes.end()) {
        if (canLoadFromToken(o)) {
          if (diamondDepth > 0 && !m.pendingStores.empty())
            return std::nullopt;
          Value addr = materializeStackAddr(o, 1, loc);
          Value bv = mach::LoadOp::create(b, loc, b.getI8Type(), m.token, addr);
          raw.push_back(Byte{bv, std::nullopt, 0, 0, 0, false});
          continue;
        }
        // Never written: whatever is there, the same each time it is read
        // (until a callee may have written there).
        raw.push_back(neverWritten(m, o) ? Byte{unwritten(o, loc), std::nullopt,
                                                0, 0, 0, false}
                                         : Byte{});
        continue;
      }
      raw.push_back(it->second);
    }
    return compose(raw, type, loc);
  }

  /// `n` bytes at the constant address `at` outside the stack, if known:
  /// read-only image bytes, bytes a store left there, or (with assumptions)
  /// writable image bytes no store wrote yet. Else nullopt: the caller
  /// emits a load from the memory token, which every store went to.
  std::optional<LV> readGlobal(const Memory &m, uint64_t at, unsigned n,
                               Type type, Location loc) {
    bool stored = false;
    for (unsigned i = 0; i < n && !stored; ++i)
      stored = m.globals.count(at + i);
    if (!stored) {
      ArrayRef<uint8_t> ro = image.readOnlyBytes(at, n);
      if (ro.size() == n) {
        APInt v(n * 8, 0);
        for (unsigned i = 0; i < n; ++i)
          v.insertBits(APInt(8, ro[i]), 8 * i);
        return LV::val(constant(v, loc));
      }
    }
    SmallVector<Byte> raw;
    SmallVector<std::pair<uint64_t, uint8_t>> assumed;
    for (unsigned i = 0; i < n; ++i) {
      if (auto it = m.globals.find(at + i); it != m.globals.end()) {
        raw.push_back(it->second);
        continue;
      }
      ArrayRef<uint8_t> init = image.readOnlyBytes(at + i, 1);
      if (init.empty()) {
        bool allowMapped =
            assume &&
            (image.isExecutable(at + i) || isLoaderHeap(at + i) ||
             (!m.unknownStore && (!m.externalCall || image.isSnapshot())));
        if (!allowMapped)
          return std::nullopt;
        init = image.mappedBytes(at + i, 1);
        if (init.size() != 1)
          return std::nullopt;
        assumed.push_back({at + i, init[0]});
      }
      raw.push_back(
          Byte{constant(APInt(8, init[0]), loc), std::nullopt, 0, 0, 0, false});
    }
    for (auto [a, v] : assumed)
      stats.assumptions.try_emplace(a, v);
    return compose(raw, type, loc);
  }

  /// A value of `type` from bytes (low byte first): slices of the values
  /// they came from, concatenated; untracked if any byte is not a value
  /// (a stack address or caller return address read back whole is preserved).
  std::optional<LV> compose(ArrayRef<Byte> raw, Type type, Location loc) {
    unsigned n = raw.size();
    // A stack address or return address read back whole; anything else mixed
    // with stack/return/untracked bytes is untracked.
    if (llvm::any_of(raw, [](const Byte &x) { return !x.v || x.stackOff; })) {
      if (n == arch->pointerBytes && raw[0].retAddr &&
          llvm::all_of(llvm::enumerate(raw), [&](auto e) {
            return e.value().retAddr && e.value().idx == e.index();
          }))
        return LV::retAddr();
      if (n == arch->pointerBytes && raw[0].stackOff && raw[0].stackScale == 2 &&
          llvm::all_of(llvm::enumerate(raw), [&](auto e) {
            return e.value().stackScale == 2 &&
                   e.value().stackOff == raw[0].stackOff &&
                   e.value().stackOff2 == raw[0].stackOff2 &&
                   e.value().v == raw[0].v && e.value().idx == e.index();
          }))
        return LV::stackSelect(raw[0].v, *raw[0].stackOff, raw[0].stackOff2);
      if (n == arch->pointerBytes && raw[0].stackOff &&
          raw[0].stackScale != 2 &&
          llvm::all_of(llvm::enumerate(raw), [&](auto e) {
            return e.value().stackOff == raw[0].stackOff &&
                   e.value().stackScale == raw[0].stackScale &&
                   e.value().idx == e.index();
          }))
        return LV::stack(*raw[0].stackOff, raw[0].stackScale);
      if (llvm::any_of(raw, [](const Byte &x) {
            return x.stackOff ? x.stackScale == 2 : !x.v;
          }))
        return LV();
    }
    // Parts of a stack address are read as bits of it.
    std::map<std::pair<int64_t, int>, Value> addresses;
    SmallVector<std::pair<Value, unsigned>> bytes;
    for (const Byte &x : raw) {
      Value v = x.v;
      if (x.stackOff) {
        Value &bits = addresses[{*x.stackOff, x.stackScale}];
        if (!bits)
          bits = stackBits(*x.stackOff, x.stackScale, loc);
        v = bits;
      }
      bytes.push_back({v, x.idx});
    }
    SmallVector<Value> parts;
    for (unsigned i = 0; i < n;) {
      Value v = bytes[i].first;
      unsigned first = bytes[i].second, len = 1;
      while (i + len < n && bytes[i + len].first == v &&
             bytes[i + len].second == first + len)
        ++len;
      unsigned vw = v.getType().getIntOrFloatBitWidth();
      Value piece = v;
      if (first != 0 || len * 8 != vw) {
        APInt k;
        if (matchPattern(v, m_ConstantInt(&k)))
          piece = constant(k.extractBits(len * 8, first * 8), loc);
        else
          piece = mach::SliceOp::create(b, loc, b.getIntegerType(len * 8), v,
                                        first * 8);
      }
      parts.push_back(piece);
      i += len;
    }
    if (parts.size() == 1)
      return LV::val(parts[0]);
    // All constant: one constant.
    APInt all(n * 8, 0);
    unsigned pos = 0;
    bool allConst = true;
    for (Value p : parts) {
      APInt k;
      if (!matchPattern(p, m_ConstantInt(&k))) {
        allConst = false;
        break;
      }
      all.insertBits(k, pos);
      pos += k.getBitWidth();
    }
    if (allConst)
      return LV::val(constant(all, loc));
    return LV::val(mach::ConcatOp::create(b, loc, type, parts).getResult());
  }

  std::set<uint64_t> calleesUsed;
  std::optional<func::FuncOp> liftCallee(uint64_t addr) {
    if (calleesUsed.insert(addr).second)
      ++stats.callees;
    if (auto it = lifted.find(addr); it != lifted.end())
      return it->second;
    x86::LiftOptions lo;
    lo.stubUntranslatable = true;
    auto f = x86::liftFunctionResolved(
        *callees, image, addr, llvm::formatv("callee_{0:x}", addr).str(), lo,
        opts.resolve);
    if (failed(f))
      return std::nullopt;
    PassManager pm(b.getContext(), func::FuncOp::getOperationName());
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    pm.addPass(createCanonicalizerPass());
    (void)pm.run(*f);
    lifted[addr] = *f;
    return *f;
  }

  std::optional<func::FuncOp> liftFragment(uint64_t addr) {
    return liftFragmentOf(code, image, addr);
  }
};

struct StripVMPass : PassWrapper<StripVMPass, OperationPass<>> {
  MLIR_DEFINE_EXPLICIT_INTERNAL_INLINE_TYPE_ID(StripVMPass)
  StringRef getArgument() const override { return "vm-strip"; }
  StringRef getDescription() const override {
    return "Erase the vm dialect's records of recovered virtual machines";
  }
  void runOnOperation() override {
    SmallVector<Operation *> dead;
    getOperation()->walk([&](Operation *op) {
      if (isa<EnterOp, InsnOp, ExitOp>(op))
        dead.push_back(op);
    });
    for (Operation *op : dead)
      op->erase();
  }
};

} // namespace

namespace {

/// Erases `rdtsc` whose result nothing uses (junk between handlers, seeds
/// of decisions that turned out constant): reading the counter changes no
/// state.
void eraseDeadTimeReads(func::FuncOp fn) {
  for (bool changed = true; changed;) {
    changed = false;
    PassManager pm(fn.getContext(), func::FuncOp::getOperationName());
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    (void)pm.run(fn);
    fn.walk([&](mach::OpaqueOp op) {
      if (op.getKind() == "rdtsc" && op->use_empty()) {
        op->erase();
        changed = true;
      }
    });
  }
}

LogicalResult attempt(func::FuncOp fn, const BinaryImage &image,
                      const DevirtualizeOptions &options,
                      DevirtualizeStats &stats, const common::ArchInfo *arch,
                      uint64_t entryAddr, bool assume, bool flat,
                      LiftedCode &code, LoopPlan *plan, bool &unrolled) {
  OpBuilder mb(fn);
  auto out = func::FuncOp::create(mb, fn.getLoc(),
                                  (fn.getName() + ".devirt").str(),
                                  fn.getFunctionType());
  Block *entry = out.addEntryBlock();
  OpBuilder b = OpBuilder::atBlockEnd(entry);
  SmallVector<LV> args;
  for (BlockArgument a : entry->getArguments()) {
    unsigned i = a.getArgNumber();
    if (i == arch->spIdx) {
      args.push_back(LV::stack(0));
    } else if (i == arch->memIdx) {
      auto m = std::make_shared<Memory>();
      m->token = a;
      // The caller's return address sits at [entry_sp + 0 .. pointerBytes - 1].
      if (arch->callPushBytes == arch->pointerBytes) {
        for (unsigned j = 0; j < arch->pointerBytes; ++j)
          m->bytes[int64_t(j)] = Byte{Value(), std::nullopt, 0, 0, j, true};
      }
      args.push_back(LV::memory(m));
    } else {
      args.push_back(LV::val(a));
    }
  }
  Evaluator ev(image, arch, options, stats, b,
               entry->getArgument(arch->spIdx),
               entry->getArgument(arch->memIdx), assume, flat, code, plan);
  bool ok = ev.runTop(fn, out, args, entryAddr);
  unrolled = ev.unrolled;
  auto giveUp = [&](const std::string &why) {
    stats.failure = why;
    out.erase();
    return failure();
  };
  if (!ok) {
    bool dispatches = false;
    fn.walk([&](cf::SwitchOp sw) {
      dispatches |= Evaluator::isDispatch(sw.getFlag());
    });
    if (!stats.interpreters && dispatches)
      return giveUp("this function is the interpreter itself (" + ev.failure +
                    "): it dispatches on bytecode it is given, so there is "
                    "no fixed program to recover; devirtualize a function "
                    "that calls it with constant bytecode (see its xrefs)");
    return giveUp(ev.failure);
  }
  if (!stats.interpreters)
    return giveUp("no interpreter run (no dispatch over fetched bytecode)");
  ev.recordEnvAssumptions();
  fn.getBody().dropAllReferences();
  fn.getBody().getBlocks().clear();
  fn.getBody().takeBody(out.getBody());
  out.erase();
  return success();
}

/// What the evaluated function `fn` (at `addr`) does, for calls of it. Its
/// calls of itself are taken to do the same: by induction over their depth.
CallSummary summarize(func::FuncOp fn, uint64_t addr,
                      const common::ArchInfo *arch) {
  eraseDeadTimeReads(fn);
  Value sp = fn.getArgument(arch->spIdx);
  auto inFrame = [&](Value at) {
    auto add = at.getDefiningOp<arith::AddIOp>();
    APInt k;
    return add && add.getLhs() == sp &&
           matchPattern(add.getRhs(), m_ConstantInt(&k)) && k.isNegative();
  };
  auto ofItself = [&](Operation *op) -> mach::CallOp {
    auto call = dyn_cast_or_null<mach::CallOp>(op);
    APInt to;
    return call && matchPattern(call.getTarget(), m_ConstantInt(&to)) &&
                   to == addr
               ? call
               : mach::CallOp();
  };
  CallSummary out;
  out.pure = true;
  for (unsigned i = 0; i < fn.getNumArguments(); ++i)
    if (i != arch->spIdx && i != arch->memIdx)
      out.preserved.insert(i);
  fn.walk([&](Operation *op) {
    if (isa<mach::CallOp>(op))
      out.pure &= bool(ofItself(op));
    else if (auto st = dyn_cast<mach::StoreOp>(op))
      out.pure &= inFrame(st.getAddr());
    else if (auto ld = dyn_cast<mach::LoadOp>(op))
      out.pure &= inFrame(ld.getAddr());
    else if (isa<mach::OpaqueOp>(op))
      out.pure = false;
    else if (auto ret = dyn_cast<func::ReturnOp>(op))
      for (unsigned i = 0; i < ret.getNumOperands(); ++i) {
        Value v = ret.getOperand(i), arg = fn.getArgument(i);
        auto call = ofItself(v.getDefiningOp());
        if (v != arg && !(call && v == call.getResult(i) &&
                          call.getArgs()[i] == arg))
          out.preserved.erase(i);
      }
  });
  for (BlockArgument a : fn.getArguments()) {
    unsigned i = a.getArgNumber();
    bool read = false;
    for (OpOperand &use : a.getUses()) {
      auto call = ofItself(use.getOwner());
      bool handedOn = call && use.getOperandNumber() != 0 &&
                      call.getArgs()[i] == a &&
                      llvm::count(call->getOperands(), Value(a)) == 1;
      // Callers keep what it preserves.
      bool returned = isa<func::ReturnOp>(use.getOwner()) &&
                      use.getOperandNumber() == i && out.preserved.count(i);
      read |= !handedOn && !returned;
    }
    if (!read)
      out.unread.insert(i);
  }
  return out;
}

/// Where functions may start, to find the one some virtual code belongs to:
/// the known functions, and near `from` code after padding (the functions of
/// a protected program often have nothing else that names them).
std::vector<uint64_t> functionStarts(const BinaryImage &image, uint64_t from) {
  constexpr uint64_t kNear = 0x10000;
  constexpr unsigned kMost = 512;
  std::vector<uint64_t> out;
  auto near = [&](uint64_t at) { return at + kNear >= from && at < from + kNear; };
  for (uint64_t at : image.functions())
    if (near(at))
      out.push_back(at);
  for (uint64_t at = (from - std::min(from, kNear)) & ~uint64_t(15);
       at < from + kNear; at += 16) {
    auto bytes = image.mappedBytes(at - 1, 2);
    if (bytes.size() != 2 || !image.isExecutable(at) || bytes[0] != 0xCC)
      continue;
    // call, jmp or push: the ways into a virtual machine
    if (bytes[1] == 0xE8 || bytes[1] == 0xE9 || bytes[1] == 0x68)
      out.push_back(at);
  }
  llvm::sort(out, [&](uint64_t a, uint64_t b) {
    auto far = [&](uint64_t at) { return at > from ? at - from : from - at; };
    return std::make_pair(far(a), a) < std::make_pair(far(b), b);
  });
  out.erase(std::unique(out.begin(), out.end()), out.end());
  if (out.size() > kMost)
    out.resize(kMost);
  return out;
}

} // namespace

LogicalResult vm::devirtualize(func::FuncOp fn, const BinaryImage &image,
                               const DevirtualizeOptions &options,
                               DevirtualizeStats &stats) {
  MLIRContext *ctx = fn.getContext();
  ctx->loadDialect<VMDialect>();
  const common::ArchInfo *arch = common::archOf(fn);
  if (!arch || fn.getBody().empty()) {
    stats.failure = "not a lifted function";
    return failure();
  }
  uint64_t entryAddr = 0;
  if (auto e = fn->getAttrOfType<IntegerAttr>("kraftwerk.entry"))
    entryAddr = e.getValue().getZExtValue();

  // Canonicalize a private clone of `fn` so dead junk and identical diamond
  // arms collapse before evaluation without modifying `fn` on failure.
  OwningOpRef<ModuleOp> tmpMod = ModuleOp::create(fn.getLoc());
  func::FuncOp workFn = cast<func::FuncOp>(
      OpBuilder::atBlockEnd(tmpMod->getBody()).clone(*fn.getOperation()));
  {
    PassManager pm(ctx, func::FuncOp::getOperationName());
    pm.addPass(createCanonicalizerPass());
    pm.addPass(createCSEPass());
    pm.addPass(createCanonicalizerPass());
    (void)pm.run(workFn);
  }

  // Exact first; then, if allowed, with writable memory read before it is
  // written holding its initial value (stated in stats.assumptions). Each with
  // calls evaluated as calls, through their resolved lifts, and then flat: a
  // call only pushes its return address and jumps, and every `ret` goes where
  // the popped value says (virtual machines whose entry is a call that never
  // returns).
  DevirtualizeStats best;
  LiftedCode code;
  code.module = ModuleOp::create(UnknownLoc::get(ctx));
  const bool trace = getenv("KRAFTWERK_VM_TRACE");
  // Entry points of functions, by address (none: no virtual machine there).
  std::map<uint64_t, std::optional<EntryPoint>> entries;
  auto fragment = [&](uint64_t addr) -> std::optional<func::FuncOp> {
    auto f = liftFragmentOf(code, image, addr);
    if (!f)
      return std::nullopt;
    return cast<func::FuncOp>(
        OpBuilder::atBlockEnd(tmpMod->getBody()).clone(*f->getOperation()));
  };
  auto entryPointOf = [&](uint64_t addr, bool assume) {
    auto [it, fresh] = entries.try_emplace(addr);
    if (!fresh)
      return it->second;
    DevirtualizeOptions few = options;
    few.maxEvaluated = 20'000;
    DevirtualizeStats probing;
    LoopPlan plan;
    plan.probe = true;
    bool unrolled = false;
    if (auto f = fragment(addr)) {
      (void)attempt(*f, image, few, probing, arch, addr, assume, /*flat=*/true,
                    code, &plan, unrolled);
      it->second = plan.own;
      f->erase();
    }
    return it->second;
  };
  // Loops are unrolled; where a branch on input data repeats they are kept.
  // Recursive virtual code becomes calls, if a function starts with it.
  std::function<bool(func::FuncOp, uint64_t, bool, bool, LoopPlan *,
                     DevirtualizeStats &, unsigned)>
      evaluate = [&](func::FuncOp f, uint64_t addr, bool assume, bool flat,
                     LoopPlan *given, DevirtualizeStats &stats,
                     unsigned depth) {
        // `f` is kept until the result is known to hold.
        func::FuncOp result;
        auto once = [&](func::FuncOp from, LoopPlan *plan, bool &unrolled) {
          stats = DevirtualizeStats();
          if (result)
            result.erase();
          result = cast<func::FuncOp>(OpBuilder::atBlockEnd(tmpMod->getBody())
                                          .clone(*from.getOperation()));
          result.setName(f.getName());
          return succeeded(attempt(result, image, options, stats, arch, addr,
                                   assume, flat, code, plan, unrolled));
        };
        auto finish = [&](bool done) {
          if (done) {
            f.getBody().dropAllReferences();
            f.getBody().getBlocks().clear();
            f.getBody().takeBody(result.getBody());
          }
          result.erase();
          return done;
        };
        bool unrolled = false;
        if (!given) {
          if (once(f, nullptr, unrolled))
            return finish(true);
          if (!unrolled)
            return finish(false);
        }
        DevirtualizeStats first = stats;
        // Program points are where jumps go to: the code without the tables
        // and targets that were resolved before, which may have made blocks
        // of one function of them.
        std::optional<func::FuncOp> plain;
        if (!given && (plain = fragment(addr)) &&
            plain->getFunctionType() != f.getFunctionType()) {
          plain->erase();
          plain.reset();
        }
        func::FuncOp source = plain ? *plain : f;
        llvm::scope_exit cleanup([&] {
          if (plain)
            plain->erase();
        });
        LoopPlan plan;
        if (given)
          plan = *given;
        bool everything = false; // what calls of itself do: from everything
                                 // down, instead of from nothing up
        constexpr unsigned kMaxRounds = 64;
        for (unsigned round = 0; round < kMaxRounds; ++round) {
          plan.dirty = false;
          plan.recursive.clear();
          plan.calledItself = false;
          bool done = once(source, &plan, unrolled);
          if (trace)
            llvm::errs() << "vm-loops " << llvm::utohexstr(addr) << " round "
                         << round << ": " << plan.headers.size()
                         << " headers, " << plan.control.size()
                         << " with control values, " << plan.callees.size()
                         << " callees, " << stats.evaluated << " ops"
                         << (plan.dirty || done ? ""
                                                : ", stopped: " + stats.failure)
                         << "\n";
          for (auto [blk, data] : plan.recursive) {
            for (uint64_t at : functionStarts(image, entryAddr)) {
              auto e = entryPointOf(at, assume);
              if (!e || e->block != blk || e->data != data)
                continue;
              plan.callees.push_back({*e, {}, false, {}});
              plan.dirty = true;
              break;
            }
          }
          bool bad = false;
          for (LoopPlan::Callee &c : plan.callees) {
            if (c.verified || plan.dirty)
              continue;
            // It must not depend on what differs at its virtual calls.
            auto g = fragment(c.entry.function);
            LoopPlan of;
            of.ownLoss = c.loss;
            DevirtualizeStats unused;
            c.verified = g && depth < 3 &&
                         evaluate(*g, c.entry.function, assume, true, &of,
                                  unused, depth + 1);
            if (c.verified) {
              CallSummary now = summarize(*g, c.entry.function, arch);
              if (!(now == c.summary)) {
                c.summary = now;
                plan.dirty = true;
              }
            }
            if (g)
              g->erase();
            bad |= !c.verified;
          }
          if (bad) {
            stats.failure = "a recursive function that does not devirtualize";
            break;
          }
          if (done && !plan.dirty && plan.calledItself) {
            CallSummary now = summarize(result, addr, arch);
            CallSummary &was = plan.ownSummary;
            bool holds = (now.pure || !was.pure) &&
                         llvm::includes(now.unread, was.unread) &&
                         llvm::includes(now.preserved, was.preserved);
            if (everything) {
              // Less, until what is assumed is what comes out.
              if (!holds) {
                now.pure &= was.pure;
                llvm::set_intersect(now.unread, was.unread);
                llvm::set_intersect(now.preserved, was.preserved);
                was = now;
                plan.dirty = true;
              }
            } else if (!holds) {
              stats.failure = "a recursive function whose calls of itself are "
                              "not understood";
              break;
            } else if (!(now == was)) {
              was = now;
              plan.dirty = true;
            }
          }
          if (!done && !plan.dirty && plan.calledItself && !everything) {
            // Code behind an inner call may need to know what the call keeps
            // (the bytecode pointer): assume that it changes nothing first.
            everything = true;
            plan.ownSummary = CallSummary();
            plan.ownSummary.pure = true;
            for (unsigned i = 0; i < source.getNumArguments(); ++i)
              if (i != arch->spIdx && i != arch->memIdx) {
                plan.ownSummary.unread.insert(i);
                plan.ownSummary.preserved.insert(i);
              }
            plan.dirty = true;
          }
          if (done && !plan.dirty)
            return finish(true);
          if (!plan.dirty)
            break;
        }
        stats.evaluated = std::max(first.evaluated, stats.evaluated);
        return finish(false);
      };
  for (bool assume : {false, true}) {
    if (assume && !options.assumeInitialGlobals)
      break;
    for (bool flat : {false, true}) {
      if (flat && !arch->callPushBytes)
        break;
      if (!evaluate(workFn, entryAddr, assume, flat, nullptr, stats, 0)) {
        if (trace)
          llvm::errs() << "vm-attempt assume=" << assume << " flat=" << flat
                       << " ops=" << stats.evaluated << " " << stats.failure
                       << "\n";
        // All failed: the reason of whichever got furthest.
        if (!stats.assumptions.empty() || !stats.envAssumptions.empty())
          stats.failure += " (assuming initial memory / environment)";
        if (best.failure.empty() || stats.evaluated > best.evaluated)
          best = stats;
        continue;
      }
      fn.getBody().dropAllReferences();
      fn.getBody().getBlocks().clear();
      fn.getBody().takeBody(workFn.getBody());
      eraseDeadTimeReads(fn);
      if (!stats.assumptions.empty() || !stats.envAssumptions.empty()) {
        // Recorded on the function too, for anyone reading the IR.
        SmallVector<Attribute> as;
        for (const auto &r : assumedRanges(stats))
          as.push_back(StringAttr::get(ctx, r));
        for (const auto &e : stats.envAssumptions)
          as.push_back(StringAttr::get(ctx, e));
        fn->setAttr("kraftwerk.vm.assumes", ArrayAttr::get(ctx, as));
      }
      return success();
    }
  }
  stats = best;
  if (stats.insns || stats.interpreters)
    stats.failure += llvm::formatv(" [after {0} insns in {1} run(s), {2} ops]",
                                   stats.insns, stats.interpreters,
                                   stats.evaluated)
                         .str();
  return failure();
}

std::vector<std::string> vm::assumedRanges(const DevirtualizeStats &stats) {
  std::vector<std::string> out;
  auto &m = stats.assumptions;
  for (auto it = m.begin(); it != m.end();) {
    uint64_t lo = it->first;
    std::string hex;
    uint64_t next = lo;
    while (it != m.end() && it->first == next) {
      if (next - lo < 16)
        hex.insert(0, llvm::formatv("{0:x-2}", it->second).str()); // low byte last
      ++next;
      ++it;
    }
    uint64_t len = next - lo;
    if (len <= 16)
      out.push_back(llvm::formatv("[{0:x}, {1} byte{2}] = 0x{3}", lo, len,
                                  len == 1 ? "" : "s", hex)
                        .str());
    else
      out.push_back(llvm::formatv("[{0:x}, {1} bytes]", lo, len).str());
  }
  return out;
}

std::unique_ptr<Pass> vm::createStripVMPass() {
  return std::make_unique<StripVMPass>();
}

void vm::registerVMPasses() { PassRegistration<StripVMPass>(); }
