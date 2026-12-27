//===- ReturnPair.h - Which registers hold a function's result --*- C++ -*-===//
//
// System V x86-64, AAPCS64 and RISC-V (LP64D) return a value of 9 to 16 bytes
// (a pointer and a length, an optional, a 128-bit integer) in two registers:
// rax:rdx, x0:x1, a0:a1; floating-point values in xmm0, v0, fa0 and, for
// structs of them, the registers after it; a struct of one of each kind in
// both (not AAPCS64). Which registers a function returns in is decided on the
// machine code: a compiler does not emit an instruction whose result nobody
// reads, so a write that reaches a return without being read is part of the
// result, and what only other code reads is not. (The lifted IR does not show
// it: a register move leaves no operation behind.)
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_RETURNPAIR_H
#define KRAFTWERK_SERVICE_RETURNPAIR_H

#include "kraftwerk/Support/BinaryImage.h"

#include "llvm/ADT/ArrayRef.h"

#include <cstdint>
#include <functional>

namespace kraftwerk::service {

/// The result registers: rax, rdx, xmm0, xmm1 (x86-64), x0, x1, v0-v3
/// (AArch64), a0, a1, fa0, fa1 (RISC-V).
enum ResultReg : unsigned { kInt0, kInt1, kFp0, kFp1, kFp2, kFp3, kResultRegs };

/// Where a result register's value at a return can come from (bits).
enum ResultFrom : unsigned {
  kFromEntry = 1,     // as it came in
  kFromResult = 2,    // written, and nothing but the return can read it
  kFromZero = 4,      // zeroed, but only to scrub it
  kFromUsed = 8,      // written and read by other code too
  kFromJunk = 16,     // a side effect: div, mul, pop
  kFromCallee = 32,   // of a call returning in it, returned as it is
  kFromCall = 64,     // of any other call, returned as it is
  kFromStale = 128,   // left by a call; the first register was set since
  kFromFlags = 256,   // arithmetic whose flags are used (`dec edx; je`)
  kFromUnknown = 512, // a block reached in a way not followed
};

/// What is known about the callee at an address.
struct CalleeResults {
  bool returns[kResultRegs] = {};
  /// May take the register as an argument.
  bool reads[kResultRegs] = {true, true, true, true, true, true};
  unsigned fpBits = 0; // of its floating-point result
};
using CalleeLookup = std::function<CalleeResults(uint64_t)>;

struct ResultSources {
  unsigned from[kResultRegs] = {}; // ResultFrom bits over all returns
  /// The width of what is written to the first vector register as a result:
  /// 32 or 64 for a scalar, 128 for a vector, 0 if the code does not say.
  unsigned fpBits = 0;
  /// Whether the register is part of the result. A result handed on is weaker
  /// evidence than one written here: any function ending in such a call has
  /// it, unless the first register was set since.
  bool isResult(ResultReg r) const {
    return !(from[r] & kFromJunk) &&
           ((from[r] & kFromResult) || ((from[r] & kFromCallee) && !(from[r] & kFromStale)));
  }
  /// Written here for the return.
  bool written(ResultReg r) const { return !(from[r] & kFromJunk) && (from[r] & kFromResult); }
};

/// The sources of the function at `entry`; none if it never returns or for
/// other architectures. `blocks`: addresses of further code of the function
/// (jump table targets are not followed here).
ResultSources resultSources(const BinaryImage &image, uint64_t entry,
                            llvm::ArrayRef<uint64_t> blocks, const CalleeLookup &callee);

} // namespace kraftwerk::service

#endif
