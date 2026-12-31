//===- FunctionEmulator.h - Run one function in Unicorn --------*- C++ -*-===//
//
// Runs a function of the image from chosen arguments, registers and memory
// and reports what it did: final registers, API calls (PE images run in the
// minimal Windows environment of Emu/WinEnvironment.h), memory writes and
// optionally the executed basic blocks. For the agent's `emulate` tool.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_FUNCTIONEMULATOR_H
#define KRAFTWERK_SERVICE_FUNCTIONEMULATOR_H

#include "kraftwerk/Emu/LoaderEmulator.h"
#include "kraftwerk/Support/BinaryImage.h"

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace kraftwerk::service {

/// A captured emulator state: the full register file and the memory that is
/// not the unchanged image (the stack, the scratch buffer and every written
/// range), taken at one program counter during a real run. Replaying from it
/// gives a context-heavy handler the real state it expects (a fat context
/// struct a caller set up), so it can be run or fuzzed standalone.
struct EmuSnapshot {
  uint64_t pc = 0;
  std::vector<std::pair<std::string, uint64_t>> regs;
  std::vector<std::pair<uint64_t, std::vector<uint8_t>>> memory;
};

struct EmulateRequest {
  uint64_t addr = 0;
  /// Integer arguments in the convention's registers (win64 for PE images,
  /// sysv otherwise), then on the stack.
  std::vector<uint64_t> args;
  /// Register overrides by name (rax..r15, rflags).
  std::map<std::string, uint64_t> regs;
  /// Memory to write before running; addresses outside mapped memory get a
  /// fresh mapping. A scratch buffer at `scratch()` is always mapped.
  std::vector<std::pair<uint64_t, std::vector<uint8_t>>> memory;
  uint64_t stopAt = 0;
  uint64_t maxInstructions = 2'000'000;
  bool trace = false;
  unsigned maxTraceBlocks = 20000;
  bool windows = false;
  /// Loader run whose thunk assignments the image's memory already holds.
  const LoaderRun *loader = nullptr;
  const std::atomic<bool> *cancel = nullptr;
  /// Capture a snapshot (into EmulateResult::snapshot) the first time the PC
  /// reaches this address, then stop. 0 disables.
  uint64_t snapshotAt = 0;
  /// Start from this snapshot instead of setting up arguments and a stack: its
  /// memory is written over the mapped image and its registers restored, and
  /// the run begins at its PC (unless `addr` is given). Null disables.
  const EmuSnapshot *restore = nullptr;
  /// Dynamic taint: mark these input bytes tainted and track the taint through
  /// registers and memory as the function runs, reporting memory accesses whose
  /// address is tainted (an attacker-controlled index/pointer) and whether a
  /// comparison on tainted data ran first. `taintLen` 0 disables. AArch64 only.
  uint64_t taintAddr = 0;
  uint64_t taintLen = 0;

  static constexpr uint64_t scratch() { return 0x0000600000000000ull; }
  static constexpr uint64_t scratchSize() { return 0x100000; }
};

struct EmulateResult {
  std::string stopReason;
  bool returned = false;
  uint64_t stoppedAt = 0;
  /// The memory fault that stopped the run, if any (for crash triage).
  enum class FaultKind { None, Read, Write, Fetch };
  FaultKind fault = FaultKind::None;
  uint64_t faultAddr = 0;
  std::vector<std::pair<std::string, uint64_t>> regs; // in a fixed order
  std::vector<std::string> apiLog;
  /// Memory writes outside the stack, merged into ranges, with the final
  /// bytes (at most 64 per range).
  struct Write {
    uint64_t addr = 0, size = 0;
    std::vector<uint8_t> bytes;
  };
  std::vector<Write> writes;
  unsigned stackWrites = 0;
  /// Basic blocks in execution order (first visits), with visit counts.
  std::vector<std::pair<uint64_t, unsigned>> blocks;
  bool traceTruncated = false;
  /// Set when EmulateRequest::snapshotAt was reached (and the run stopped).
  std::shared_ptr<EmuSnapshot> snapshot;
  /// Dynamic-taint findings (when EmulateRequest::taintLen was set): a memory
  /// access whose address was computed from tainted input. `bounded` means a
  /// comparison on tainted data executed before it on this path.
  struct TaintSink {
    uint64_t pc = 0;        // the accessing instruction
    uint64_t accessAddr = 0; // the tainted effective address
    bool isWrite = false;
    bool bounded = false;
  };
  std::vector<TaintSink> taintSinks;
  /// A double-fetch (TOCTOU): the same address in the shared input region was
  /// read more than once on this path, with a comparison on tainted data
  /// between the reads -- the value is validated, then re-read and used.
  struct DoubleFetch {
    uint64_t addr = 0;      // the shared address read twice
    uint64_t firstPc = 0;   // the read that fed (or preceded) the check
    uint64_t secondPc = 0;  // the later read, after the check
  };
  std::vector<DoubleFetch> doubleFetches;
  /// A buffer overflow: a store of attacker-derived (tainted) data past the
  /// end of a buffer whose capacity was seen being set (a memset-style fill)
  /// earlier on this path.
  struct Overflow {
    uint64_t pc = 0;        // the store that crossed the end
    uint64_t base = 0;      // the destination buffer
    uint64_t capacity = 0;  // its filled size
    uint64_t wroteTo = 0;   // one past the furthest byte written
  };
  std::vector<Overflow> overflows;
  /// Set when taint tracking ran but the architecture is unsupported (x86).
  bool taintUnsupported = false;
};

llvm::Expected<EmulateResult> emulateFunction(const BinaryImage &image,
                                              const EmulateRequest &request);

} // namespace kraftwerk::service

#endif
