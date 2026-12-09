//===- IREvaluator.h - Concrete runs of a lifted function -------*- C++ -*-===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// Runs an optimized lifted function (integer IR, as the LLVM export makes
// it) on concrete entry values over a memory that is a pseudo-random
// function of the address until written. Used to compare VM handlers by
// what they do rather than by how their code reads.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_IREVALUATOR_H
#define KRAFTWERK_SERVICE_IREVALUATOR_H

#include "llvm/ADT/APInt.h"
#include "llvm/ADT/STLFunctionalExtras.h"

#include <cstdint>
#include <string>
#include <vector>

namespace llvm {
class Function;
class Value;
} // namespace llvm

namespace kraftwerk::service {

struct IRRun {
  bool ok = false;
  std::string error;             ///< why the run stopped
  unsigned exitBlock = 0;        ///< position of the exit's block
  bool returned = false;         ///< ret (else a jump_indirect call)
  uint64_t target = 0;           ///< the jump's target
  struct Store {
    uint64_t addr;
    unsigned bits;
    llvm::APInt value;
  };
  std::vector<Store> stores;     ///< in order, filtered by `keepStore`
  std::vector<llvm::APInt> state; ///< exit state, by state index
};

/// One run of `f` with its arguments set to `args` (by position) and
/// memory byte b at address a = byte of hash(a, memorySeed) until stored.
/// `keepStore` decides which stores are recorded (all are performed). With
/// `sparse`, about half the unwritten qwords read as zero (so tests of
/// memory against zero go both ways over a few runs).
IRRun runIR(llvm::Function &f, const std::vector<llvm::APInt> &args,
            uint64_t memorySeed, bool sparse,
            llvm::function_ref<bool(llvm::Value *ptr)> keepStore,
            unsigned maxSteps = 200000);

/// A 64-bit mix (splitmix64).
uint64_t mix64(uint64_t x);

} // namespace kraftwerk::service

#endif
