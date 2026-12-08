//===- Onnx.h - ONNX models: graph, initializers, checks --------*- C++ -*-===//
//
// ONNX files are a protobuf ModelProto (decoded here by hand: no protobuf
// dependency). They hold no code: the graph names operators the runtime
// implements. What matters for safety: operators from custom domains (a
// native library the runtime has to load), external data whose location
// leaves the model's directory (absolute paths, "..": the model reads any
// file when it is loaded), and whether the graph and its initializers are
// what they claim (names defined before use, sizes matching shapes).
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_ML_ONNX_H
#define KRAFTWERK_ML_ONNX_H

#include "kraftwerk/ML/Pickle.h"
#include "kraftwerk/ML/Tensors.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/Support/raw_ostream.h"

#include <map>
#include <memory>
#include <string>
#include <vector>

namespace kraftwerk::ml::onnx {

struct Attribute {
  std::string name;
  int type = 0;      ///< AttributeProto.AttributeType.
  std::string text;  ///< The value for display.
  std::vector<unsigned> graphs; ///< Subgraphs (indices into Model::graphs).
};

struct Node {
  std::string name, opType, domain;
  std::vector<std::string> inputs, outputs;
  std::vector<Attribute> attributes;
  uint64_t offset = 0; ///< File offset of the NodeProto.
};

struct Initializer {
  std::string name;
  int dataType = 0;
  std::vector<int64_t> dims;
  uint64_t offset = 0;             ///< File offset of the TensorProto.
  uint64_t rawOffset = 0, rawSize = 0; ///< raw_data inside the file.
  uint64_t typedValues = 0;        ///< float_data, int64_data, ... count.
  /// Packed float_data / double_data (one field) inside the file.
  uint64_t typedOffset = 0, typedSize = 0;
  bool external = false;
  std::string location; ///< external_data "location".
  uint64_t extOffset = 0, extLength = 0;
};

struct ValueInfo {
  std::string name, type; ///< type as text: "float32[1, 3, 224, 224]".
};

struct Graph {
  std::string name;
  unsigned parent = ~0u; ///< Enclosing graph (subgraphs), ~0u for the main one.
  std::string owner;     ///< "If 'cond' then_branch" for subgraphs.
  std::vector<Node> nodes;
  std::vector<Initializer> initializers;
  std::vector<ValueInfo> inputs, outputs, valueInfo;
};

struct Function {
  std::string name, domain;
  std::vector<std::string> inputs, outputs;
  unsigned graph = 0; ///< Its nodes, as a graph in Model::graphs.
};

struct Model {
  int64_t irVersion = 0, modelVersion = 0;
  std::string producer, producerVersion, domain, doc;
  std::vector<std::pair<std::string, int64_t>> opsets;
  std::vector<std::pair<std::string, std::string>> metadata;
  std::vector<Graph> graphs; ///< [0] is the main graph.
  std::vector<Function> functions;
  std::vector<Finding> findings;
  Verdict verdict = Verdict::Allowed;
  bool parsed = false;
};

/// A cheap check: does this look like a serialized ModelProto?
bool looksLikeOnnx(llvm::ArrayRef<uint8_t> data);
Model parse(llvm::ArrayRef<uint8_t> data);

/// Canonical dtype name (F32, I64, ...) of an ONNX TensorProto data type.
const char *dataTypeName(int t);

/// Initializers of the main graph and subgraphs as tensors.
std::vector<TensorInfo> tensors(const Model &m);

void printSummary(const Model &m, llvm::raw_ostream &os);
/// The graph as text: one line per node, subgraphs indented.
void printGraph(const Model &m, llvm::raw_ostream &os);

} // namespace kraftwerk::ml::onnx

#endif
