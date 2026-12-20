//===- Unflatten.h - Paths through flattening dispatchers -------*- C++ -*-===//
//
// Control-flow flattening replaces the edges of a function by `state = K;
// goto dispatcher`, where the dispatcher compares the state with constants.
// findDispatcherPaths finds, on a simplified lift, the edges that enter such
// a compare chain with a constant state, and the blocks the chain runs
// through for it. Lifted again with a copy of those blocks per edge
// (LiftOptions::edgePaths) the conditions of the copies are constant, and
// the edge goes where the original code went.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_TARGET_X86_UNFLATTEN_H
#define KRAFTWERK_TARGET_X86_UNFLATTEN_H

#include "kraftwerk/Support/BinaryImage.h"
#include "kraftwerk/Target/Common/Lifter.h"

#include "mlir/Dialect/Func/IR/FuncOps.h"
#include "llvm/ADT/DenseSet.h"

namespace kraftwerk::x86 {

/// Adds the paths found in `fn` (a simplified lift with `info`, of which
/// the blocks in `live` can run) to `opts.edgePaths`, and the selects that
/// choose between two constant states to `opts.splitSelects`. Returns how
/// many edges were added or got a longer path.
unsigned findDispatcherPaths(mlir::func::FuncOp fn, const BinaryImage &image,
                             const common::LiftOptions::Info &info,
                             const llvm::DenseSet<mlir::Block *> &live,
                             common::LiftOptions &opts);

} // namespace kraftwerk::x86

#endif
