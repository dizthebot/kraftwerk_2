//===- StackFrame.h - The C view's own stack, made readable ------*- C++ -*-===//
//
// The C view runs a function on a stack of its own: one oversized alloca
// named "stack" (LiftPipeline.cpp, addCWrapper), so that no access the lifted
// code makes near its frame is out of bounds while LLVM optimizes. These two
// steps make what is left of it readable. They must run after the last
// optimization: a smaller object is a promise LLVM would exploit.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_STACKFRAME_H
#define KRAFTWERK_SERVICE_STACKFRAME_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace llvm {
class Function;
}

namespace kraftwerk::service {

/// A named range of the frame ("buf_50"), `off` bytes into the alloca.
struct FrameSlot {
  int64_t off = 0;
  uint64_t size = 0;
  std::string name;
};

/// Cuts the unused low end off the "stack" alloca of `f`. `entrySp`: the
/// entry stack pointer's offset in it. Returns the new offset, or nullopt
/// (nothing changed) unless every use of the frame's address is understood:
/// constant offsets only, each ending in a load, a store, a comparison, or
/// handed out (a call argument, a stored pointer). What lies above the lowest offset stays
/// one object, so neighbouring buffers stay neighbours.
std::optional<int64_t> compactStackFrame(llvm::Function &f, int64_t entrySp);

/// Gives the slots' addresses names: `%buf_50 = getelementptr ... %stack`,
/// and constant addresses inside a slot become offsets from it. The slots
/// stay parts of the one frame. Returns the number of slots named.
unsigned nameFrameSlots(llvm::Function &f, const std::vector<FrameSlot> &slots);

} // namespace kraftwerk::service

#endif // KRAFTWERK_SERVICE_STACKFRAME_H
