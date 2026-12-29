//===- FunctionDiscovery.h - Function starts and extents -------*- C++ -*-===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// Finds the functions of a binary and where each ends, in parallel:
//
//  1. Seeds: symbols, exports, the entry point, PE .pdata, ELF/Mach-O
//     .eh_frame FDEs (every function with unwind info, also in stripped
//     binaries), debug info, user-defined functions.
//  2. Closure: a pool of threads walks functions by recursive descent
//     (jump tables followed, jumps to other starts are tail calls, calls of
//     functions that never return end a path); each direct call target goes
//     onto the shared work list.
//  3. Noreturn fixpoint: imports such as exit/abort/__stack_chk_fail and
//     functions whose every path ends in one; their callers are walked
//     again (their extents end at the call), until nothing changes.
//  4. Candidates: code addresses stored in data (callbacks, vtables) or
//     taken with lea, and the starts of gaps between known code (padding
//     skipped). Each is walked and validated: no invalid or privileged
//     instructions, no jump into known instructions, no overlap; gap
//     starts also need a prologue score or alignment after padding.
//     Accepted candidates seed step 2 again, until no new function turns up.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_FUNCTIONDISCOVERY_H
#define KRAFTWERK_SERVICE_FUNCTIONDISCOVERY_H

#include "kraftwerk/Service/Disassembler.h"
#include "kraftwerk/Support/BinaryImage.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace kraftwerk::service {

/// Where a function start came from (the most certain source wins).
enum class FunctionSource {
  Seed,      // symbol, export, entry point, .pdata, debug info, user
  EhFrame,   // an .eh_frame FDE
  Guard,     // the PE Control Flow Guard function table
  Call,      // a direct call target
  Pointer,   // a code address in data or taken with lea
  Prologue,  // the start of a gap between known code
  Jump,      // the target of a tail jump (a jump across another function)
};
const char *functionSourceName(FunctionSource s);

struct DiscoveredFunction {
  uint64_t addr = 0;
  uint64_t end = 0;           // one past the highest instruction byte
  unsigned instructions = 0;
  FunctionSource source = FunctionSource::Seed;
  bool noReturn = false;
};

struct DiscoveryOptions {
  unsigned threads = 0;       // 0: the hardware's
  bool ehFrame = true;        // seed from .eh_frame
  bool pointers = true;       // code addresses in data and lea operands
  bool gaps = true;           // validated gap starts
  unsigned maxInstructions = 50000; // per function walk
  /// Seeds only from the entry point and exports (no symbols, .pdata,
  /// debug info, unwind info): measures the analysis against them.
  bool entryOnly = false;
};

struct DiscoveryProgress {
  std::atomic<unsigned> functions{0}; // known so far
  std::atomic<unsigned> walked{0};    // walks done
  std::atomic<bool> cancel{false};
  std::mutex mu;
  std::string phase;
  void setPhase(std::string p) {
    std::lock_guard<std::mutex> g(mu);
    phase = std::move(p);
  }
};

/// The functions of `image`, sorted by address. `seeds`: known starts (with
/// their source); .eh_frame starts are added when `opts.ehFrame`.
std::vector<DiscoveredFunction>
discoverFunctions(const BinaryImage &image, const Disassembler &dis,
                  const std::vector<std::pair<uint64_t, FunctionSource>> &seeds,
                  const DiscoveryOptions &opts = {},
                  DiscoveryProgress *progress = nullptr);

/// Walks single functions the way the discovery that found `functions` did:
/// jump tables followed, ending at calls that never return and at other
/// functions.
class FunctionWalker {
public:
  FunctionWalker(const BinaryImage &image,
                 const std::vector<DiscoveredFunction> &functions);
  ~FunctionWalker();
  FunctionExtent walk(const BinaryImage &image, const Disassembler &dis,
                      uint64_t entry, unsigned maxInstructions) const;

private:
  struct Impl;
  std::unique_ptr<Impl> impl;
};

/// Function starts from the image's .eh_frame (ELF) or __eh_frame (Mach-O)
/// section: the initial location of each FDE.
std::vector<uint64_t> ehFrameStarts(const BinaryImage &image);
/// The same with each FDE's end (initial location + address range).
std::vector<std::pair<uint64_t, uint64_t>> ehFrameRanges(const BinaryImage &image);

/// Whether an import or symbol name is a function that never returns
/// (exit, abort, __stack_chk_fail, ExitProcess, __cxa_throw, ...).
bool isNoReturnName(llvm::StringRef name);

} // namespace kraftwerk::service

#endif
