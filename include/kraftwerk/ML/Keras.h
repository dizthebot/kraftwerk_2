//===- Keras.h - Keras model configs: Lambda code, imports ------*- C++ -*-===//
//
// A Keras model is rebuilt from its JSON config (config.json in a .keras
// zip, the model_config attribute of a legacy .h5 file). Loading it can run
// code in two ways: Lambda layers carry their function as marshaled Python
// bytecode, and every serialized object names a module that Keras imports
// and an attribute it takes from it ({"module": "os", "class_name":
// "function", "config": "system"}). This finds both and judges them.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_ML_KERAS_H
#define KRAFTWERK_ML_KERAS_H

#include "kraftwerk/ML/Pickle.h"
#include "kraftwerk/ML/PyCode.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"

#include <string>
#include <vector>

namespace kraftwerk::ml::keras {

struct Layer {
  std::string path, name, className, module;
};

struct Lambda {
  std::string path, layer; ///< JSON path of the function, the layer's name.
  size_t codeBytes = 0;    ///< Marshaled size.
  py::ObjRef code;         ///< The code object (null if it did not decode).
  std::string error;
  py::CodeReport report;
};

/// A module attribute the config makes Keras import.
struct Ref {
  std::string path, module, name;
  std::string kind; ///< "function", "class", "custom object".
  Verdict verdict = Verdict::Allowed;
  std::string why;
};

struct Report {
  std::string source; ///< "config.json", "HDF5 attribute at 0x...".
  std::string kerasVersion, backend, modelClass;
  std::vector<Layer> layers;
  std::vector<Lambda> lambdas;
  std::vector<Ref> refs;
  std::vector<Finding> findings;
  Verdict verdict = Verdict::Allowed;
  std::string config; ///< Pretty-printed.
};

/// Analyzes a config; findings point at `offset` (the config's bytes).
Report analyze(llvm::StringRef json, uint64_t offset, llvm::StringRef source);

/// Finds a Keras model config in an HDF5 file (the JSON text of the
/// model_config attribute; no HDF5 parsing): its offset and text.
bool findHdf5Config(llvm::ArrayRef<uint8_t> data, uint64_t &offset,
                    std::string &json);

void printReport(const Report &r, llvm::raw_ostream &os);
/// Each Lambda's code: disassembly, names and verdict.
void printLambdas(const Report &r, llvm::raw_ostream &os);

} // namespace kraftwerk::ml::keras

#endif
