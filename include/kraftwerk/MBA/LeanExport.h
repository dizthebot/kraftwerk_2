//===- LeanExport.h - Z3 proof steps as Lean theorems -----------*- C++ -*-===//
//
// Translates the assertions of a Z3 query that came back unsat into a Lean
// 4 theorem ("these can never all hold", over BitVec and Bool, proven with
// bv_decide) and adds it to the thread's lean::Recording (Support/Lean.h).
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_MBA_LEANEXPORT_H
#define KRAFTWERK_MBA_LEANEXPORT_H

#include "kraftwerk/Support/Lean.h"

#include "mlir/IR/Location.h"

#include <z3++.h>

#include <optional>
#include <string>
#include <vector>

namespace kraftwerk::lean {

/// The text after `theorem NAME`: binders, `: (A1 && ... && An) = false
/// := by bv_decide`. Free constants become `x0, x1, ...`; large shared
/// subterms become `(tK : T) (hK : tK = ...)` binders. nullopt (and `why`)
/// for an operator Lean's BitVec has no counterpart for.
std::optional<std::string> unsatBody(const std::vector<z3::expr> &assertions,
                                     unsigned &inputs, unsigned &inputBits,
                                     std::string &why);

/// The instruction address of a lifted op's location (0 if none).
uint64_t addrOf(mlir::Location loc);

/// Records `assertions` (known to be unsatisfiable) when a recording is
/// active.
void recordUnsat(llvm::StringRef kind, uint64_t addr, llvm::StringRef claim,
                 const std::vector<z3::expr> &assertions);

/// s.check(), and on unsat records the solver's assertions.
z3::check_result check(z3::solver &s, llvm::StringRef kind, uint64_t addr,
                       llvm::StringRef claim);

} // namespace kraftwerk::lean

#endif
