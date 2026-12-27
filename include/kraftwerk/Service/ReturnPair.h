//===- ReturnPair.h - Results in two registers ------------------*- C++ -*-===//
//
// System V x86-64 and AAPCS64 return a value of 9 to 16 bytes (a pointer and
// a length, an optional, a 128-bit integer) in two registers: rax:rdx, x0:x1.
// Whether a function does so is decided on the machine code: a compiler does
// not emit an instruction whose result nobody reads, so a write of rdx that
// reaches a return without being read is part of the result. (The lifted IR
// does not show it: a register move leaves no operation behind.)
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_RETURNPAIR_H
#define KRAFTWERK_SERVICE_RETURNPAIR_H

#include "kraftwerk/Support/BinaryImage.h"

#include "llvm/ADT/ArrayRef.h"

#include <cstdint>
#include <functional>

namespace kraftwerk::service {

/// Where the second result register's value at a return can come from (bits).
enum SecondReturn : unsigned {
  kSecondEntry = 1,    // as it came in
  kSecondResult = 2,   // written, and nothing but the return can read it
  kSecondZero = 4,     // zeroed, but only to scrub it
  kSecondUsed = 8,     // written and read by other code too
  kSecondJunk = 16,    // a side effect: div, mul, pop
  kSecondCallPair = 32,  // of a call returning a pair, returned as it is
  kSecondCall = 64,      // of any other call, returned as it is
  kSecondStale = 128,    // left by a call; the first register was set since
  kSecondFlags = 256,    // arithmetic whose flags are used (`dec edx; je`)
  kSecondUnknown = 512,  // a block reached in a way not followed
};

/// What is known about the callee at an address.
struct PairCallee {
  bool returnsPair = false;
  bool readsSecond = true; // may take the second register as an argument
};
using PairLookup = std::function<PairCallee(uint64_t)>;

/// All SecondReturn bits over the returns of the function at `entry`; 0 if it
/// never returns or the architecture has no such pair. `blocks`: addresses of
/// further code of the function (jump table targets are not followed here).
unsigned secondReturnSources(const BinaryImage &image, uint64_t entry,
                             llvm::ArrayRef<uint64_t> blocks,
                             const PairLookup &callee);

/// Whether those sources make the second register part of the result.
bool isPairReturn(unsigned sources);

} // namespace kraftwerk::service

#endif
