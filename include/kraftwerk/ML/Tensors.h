//===- Tensors.h - Tensors of a model file and their statistics -*- C++ -*-===//
//
// One table for the tensors of safetensors files, PyTorch checkpoints
// (names from the state dict, data in the zip's storages) and GGUF files,
// and statistics over their values (min, max, mean, standard deviation,
// NaN, Inf and zero counts), computed from the mapped file on demand.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_ML_TENSORS_H
#define KRAFTWERK_ML_TENSORS_H

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdint>
#include <string>
#include <vector>

namespace kraftwerk::ml {

struct ModelFile;

struct TensorInfo {
  std::string name;
  /// Canonical: F64 F32 F16 BF16 I64 I32 I16 I8 U8 BOOL ..., Q8_0 (GGUF),
  /// or the format's own name for a type statistics do not read.
  std::string dtype;
  std::vector<int64_t> shape;
  uint64_t elements = 0;
  /// File offset of the first byte and the bytes the data spans; `readable`
  /// is false if the data is not stored plainly in the file (compressed
  /// entry, missing, out of bounds) or not contiguous.
  uint64_t offset = 0, bytes = 0;
  bool readable = false;
  bool bigEndian = false;
  /// Where it is described: safetensors header (8), GGUF tensor info,
  /// the pickle opcode that rebuilds it.
  uint64_t infoOffset = 0;
  std::string where; ///< "data/0 +128", "" for flat formats.
};

struct TensorStats {
  bool ok = false;
  std::string error; ///< Why there are no statistics.
  uint64_t count = 0, nan = 0, inf = 0, zeros = 0;
  double min = 0, max = 0, mean = 0, stddev = 0;
};

/// Canonical dtype of a torch storage class name (torch.FloatStorage ->
/// F32); "" if unknown.
const char *torchStorageDtype(llvm::StringRef storage);
/// Bits per element of a canonical dtype; 0 if unknown.
unsigned dtypeBits(llvm::StringRef dtype);

/// The tensors of an analyzed model file, in file order.
std::vector<TensorInfo> modelTensors(const ModelFile &m);

TensorStats tensorStats(llvm::ArrayRef<uint8_t> file, const TensorInfo &t);

/// The table, with statistics if `stats` (reading every tensor).
void printTensors(llvm::ArrayRef<uint8_t> file,
                  const std::vector<TensorInfo> &ts, bool stats,
                  llvm::raw_ostream &os);

} // namespace kraftwerk::ml

#endif
