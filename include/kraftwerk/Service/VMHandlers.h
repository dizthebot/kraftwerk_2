//===- VMHandlers.h - Summaries of a VM's handlers --------------*- C++ -*-===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// The first step of devirtualizing a threaded VM without a fixed program:
// read its handler table, lift every handler on its own (from the state the
// previous dispatch hands over) and summarize what it does at each exit, in
// terms of the registers at its entry: registers changed, stores in program
// order, the next dispatch target. Handlers with the same summary are exact
// duplicates; with the same shape (constants masked) they are mutated
// copies of one handler. See docs/vm-dialect.md, "Handler summaries".
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_VMHANDLERS_H
#define KRAFTWERK_SERVICE_VMHANDLERS_H

#include "kraftwerk/Service/LiftPipeline.h"

#include "llvm/ADT/APInt.h"

#include <atomic>
#include <set>
#include <cstdint>
#include <string>
#include <vector>

namespace kraftwerk {
class BinaryImage;

namespace service {

enum class HandlerTableKind {
  Rel32, ///< int32 entries added to the table's address
  Abs64, ///< absolute 64-bit addresses
};

/// The handlers in the table at `table`: entries from the start while they
/// point into executable memory, at most `maxEntries`.
std::vector<uint64_t> readHandlerTable(const BinaryImage &image, uint64_t table,
                                       HandlerTableKind kind,
                                       size_t maxEntries = 1 << 16);

/// One way out of a handler.
struct HandlerExit {
  std::string kind;  ///< "dispatch" (computed jump), "return", "jump"
  std::string next;  ///< the jump target as an expression
  std::string cond;  ///< the path condition, empty if the only exit
  std::vector<std::string> regs;   ///< "reg = expr" for changed registers
  std::vector<std::string> stores; ///< "[addr]:bits = expr" in order
  /// Entry registers (state indexes) each of `regs` reads, its own index,
  /// and the ones the stores, the target and the condition read.
  std::vector<std::set<unsigned>> regInputs;
  std::vector<unsigned> regIndex;
  std::set<unsigned> baseInputs;
  std::set<unsigned> targetInputs; ///< read by the dispatch target
};

/// One concrete run of a handler (see HandlerSummary::behaviour).
struct HandlerRun {
  bool returned = false;
  uint64_t target = 0;
  struct Store {
    uint64_t addr;
    llvm::APInt value;
  };
  std::vector<Store> stores;        ///< outside the machine stack, in order
  std::vector<uint64_t> state;      ///< exit state (low 64 bits)
};

/// What all summarized handlers share: the VM's state registers, its key
/// slot, and the operations (behaviour without the key schedule).
struct VMOperation {
  uint64_t hash = 0;
  std::vector<size_t> members;      ///< indexes into the summaries
  unsigned keySchedules = 0;        ///< distinct key updates among them
  std::string name;                 ///< a representative, named
};

struct VMShape {
  std::vector<std::string> stateRegs;
  std::string vip, ctx;             ///< register names, empty if unknown
  bool hasKey = false;
  int64_t keyOffset = 0;            ///< ctx + keyOffset holds the key
  unsigned keyStoredBy = 0;         ///< handlers that update it
  std::vector<VMOperation> operations; ///< largest first
};

struct HandlerSummary {
  uint64_t addr = 0;
  std::string error;              ///< non-empty: lift or summary failed
  std::vector<HandlerExit> exits;
  unsigned instructions = 0;      ///< lifted machine instructions
  uint64_t hash = 0;              ///< of the summary text
  uint64_t shapeHash = 0;         ///< with constants masked
  /// Behaviour: the handler run on random entry states over a shared
  /// pseudo-random memory (same states for every handler). 0: not run (an
  /// operation the evaluator does not know, a loop over its budget).
  uint64_t behaviour = 0;
  uint64_t effectHash = 0;              ///< stores, exit, target per trial
  std::vector<uint64_t> regHash;        ///< per state value, over trials
  std::string behaviourNote;            ///< why there is no behaviour
  std::vector<HandlerRun> runs;         ///< the runs behind `behaviour`
  uint64_t operation = 0;               ///< behaviour without the key update
  uint64_t keyUpdate = 0;               ///< the key update alone
  /// Registers outside the VM's state that its stores or target read
  /// (a handler bridging host and VM: entry, exit, native calls).
  std::vector<std::string> hostReads;
  std::string text() const;       ///< the summary, one fact per line
};

struct HandlerSummaryOptions {
  bool snapshot = false;
  bool mba = false;
  bool keepStack = false;  ///< also list stores to the machine stack
  /// Show only the VM's state registers: those most dispatching handlers
  /// read in their stores, targets or conditions (instruction pointer,
  /// context).
  bool liveOnly = true;
  /// Random entry states for the behaviour hash; every other one over
  /// memory where about half the qwords are zero.
  unsigned trials = 8;
  /// Name the operations: summarize one handler of each with MBA and the
  /// VM's names (vip, ctx[K], key, ins[c], op(c)).
  bool nameOperations = true;
  /// Set by summarizeHandlers for its naming pass.
  int vipIdx = -1, ctxIdx = -1;
  bool namingKey = false;
  int64_t namingKeyOffset = 0;
  unsigned threads = 0;    ///< 0: hardware concurrency
  /// The VM's handlers: a handler's lift ends where it jumps to one (its
  /// dispatch). Empty: the summarized handlers themselves.
  std::set<uint64_t> handlers;
  const std::atomic<bool> *cancel = nullptr;
};

/// Summaries of the handlers at `addrs`, in order (lifted in parallel).
/// `live` receives the VM's state registers (names); behaviours compare
/// the effects and these registers.
std::vector<HandlerSummary>
summarizeHandlers(const BinaryImage &image, const std::vector<uint64_t> &addrs,
                  const HandlerSummaryOptions &opts,
                  std::vector<std::string> *live = nullptr,
                  VMShape *shape = nullptr);

} // namespace service
} // namespace kraftwerk

#endif
