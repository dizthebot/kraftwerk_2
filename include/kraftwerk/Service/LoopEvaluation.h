//===- LoopEvaluation.h - Loops computed at lift time ----------*- C++ -*-===//
//
// A loop whose state starts out known (integrity checks: a checksum over
// the program's own code, a decryption loop over constant data) is run at
// lift time over the image's bytes and replaced by what it leaves: the
// values used after it and its last stores. Values from outside the loop
// may pass through it unchanged; nothing unknown may decide a branch or an
// address.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_LOOPEVALUATION_H
#define KRAFTWERK_SERVICE_LOOPEVALUATION_H

#include <string>
#include <vector>

namespace llvm {
class Module;
}

namespace kraftwerk {
class BinaryImage;

namespace service {

/// Evaluates the top-level loops of the module's functions that can be
/// computed (see above): loads from constant addresses read the image
/// (BinaryImage::mappedBytes for a snapshot, else readOnlyBytes). Returns
/// the number of loops replaced; `notes` gets one line per loop.
unsigned evaluateConstantLoops(llvm::Module &m, const BinaryImage &image,
                               std::vector<std::string> *notes = nullptr);

} // namespace service
} // namespace kraftwerk

#endif
