//===- ModelFile.h - Containers ML models ship in ---------------*- C++ -*-===//
//
// Finds the pickles in a model file and checks the container around them:
// plain (and concatenated) pickles, PyTorch zip checkpoints (torch.save
// since 1.6, TorchScript archives), the legacy PyTorch format, NumPy .npy
// and .npz, joblib dumps (plain or zlib/gzip compressed, with the arrays
// joblib writes between the opcodes).
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_ML_MODELFILE_H
#define KRAFTWERK_ML_MODELFILE_H

#include "kraftwerk/ML/Gguf.h"
#include "kraftwerk/ML/Jinja.h"
#include "kraftwerk/ML/Keras.h"
#include "kraftwerk/ML/Onnx.h"
#include "kraftwerk/ML/Pickle.h"
#include "kraftwerk/ML/Tensors.h"
#include "kraftwerk/ML/TorchScript.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"

#include <memory>
#include <string>
#include <vector>

namespace kraftwerk::ml {

/// One pickle in the file, evaluated and judged.
struct PickleUnit {
  std::string name; ///< "archive/data.pkl", "pickle 1", "legacy: data", ...
  /// Offsets are file offsets unless this says otherwise (a compressed
  /// container entry: offsets inside the decompressed data).
  std::string offsetNote;
  DecodedPickle pickle;
  Evaluation eval;
  PickleReport report;
  /// False for pickles the format's loader never reads (after the end,
  /// hidden between zip entries, ...): still disassembled and judged.
  bool readByLoader = true;
};

/// A member of a zip container.
struct ContainerEntry {
  std::string name;
  uint64_t offset = 0;     ///< Local header offset.
  uint64_t dataOffset = 0; ///< First data byte.
  uint64_t size = 0, compressedSize = 0;
  uint16_t method = 0;
};

/// A tensor storage a checkpoint references.
struct StorageRef {
  std::string key, type, location;
  uint64_t numel = 0;
  std::string entry; ///< Container entry holding it ("" if missing).
};

struct ModelFile {
  /// "pickle", "PyTorch zip", "TorchScript zip", "PyTorch legacy",
  /// "NumPy .npy", "NumPy .npz", "joblib", "zip".
  std::string format;
  /// Lines "key: value" describing the file (version, byte order, dtype).
  std::vector<std::pair<std::string, std::string>> info;
  std::vector<ContainerEntry> entries;
  std::vector<PickleUnit> pickles;
  std::vector<StorageRef> storages;
  /// Tensors of safetensors files and PyTorch zips (GGUF: modelTensors()).
  std::vector<TensorInfo> tensors;
  std::vector<Finding> findings;
  /// GGUF files: the parsed file and the lint of each chat template
  /// (name, text, report).
  std::shared_ptr<GgufFile> gguf;
  struct ChatTemplate {
    std::string name, text;
    jinja::LintReport lint;
  };
  std::vector<ChatTemplate> templates;
  /// Keras models (.keras zip, legacy .h5): the config, analyzed.
  std::shared_ptr<keras::Report> keras;
  /// ONNX models: the decoded ModelProto.
  std::shared_ptr<onnx::Model> onnx;
  /// TorchScript archives: the code in code/, analyzed.
  std::shared_ptr<ts::Report> torchScript;
  Verdict verdict = Verdict::Allowed;
  bool weightsOnlyLoads = true;
  std::string weightsOnlyReject;
  /// True if the file holds no pickle at all (no code by design; a GGUF's
  /// chat templates are judged separately).
  bool noCode() const { return pickles.empty(); }
};

/// Sniffs and analyzes a model file. Never fails: what cannot be read is a
/// finding. `fileName` helps only to pick between ambiguous formats.
ModelFile analyzeModelFile(llvm::ArrayRef<uint8_t> data,
                           llvm::StringRef fileName = "");

/// True if the bytes look like a file analyzeModelFile understands
/// (pickle, zip with a .pkl or .npy, NumPy magic, compressed joblib).
bool looksLikeModelFile(llvm::ArrayRef<uint8_t> data);

/// Overview: format, entries, pickles, verdict, findings.
void printModelSummary(const ModelFile &m, llvm::raw_ostream &os);
/// Imports and calls per pickle with their verdicts.
void printModelCalls(const ModelFile &m, llvm::raw_ostream &os);
/// The same for one pickle.
void printPickleCalls(const PickleUnit &u, llvm::raw_ostream &os);

} // namespace kraftwerk::ml

#endif
