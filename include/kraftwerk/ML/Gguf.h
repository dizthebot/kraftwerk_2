//===- Gguf.h - GGUF (llama.cpp / ggml) model files -------------*- C++ -*-===//
//
// Parses and validates GGUF files (versions 1-3, either byte order): every
// count, length, type id, shape and offset is checked against the file and
// against what llama.cpp accepts; each finding names the field, its file
// offset and why. GGUF holds no code: the views are metadata, the tensor
// table, the layer structure drawn from the tensor names, the tokenizer and
// the chat template (see Jinja.h).
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_ML_GGUF_H
#define KRAFTWERK_ML_GGUF_H

#include "kraftwerk/ML/Pickle.h"

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace kraftwerk::ml {

/// GGUF metadata value types.
enum class GgufType : uint32_t {
  UInt8 = 0, Int8 = 1, UInt16 = 2, Int16 = 3, UInt32 = 4, Int32 = 5,
  Float32 = 6, Bool = 7, String = 8, Array = 9, UInt64 = 10, Int64 = 11,
  Float64 = 12,
};
const char *ggufTypeName(uint32_t t); ///< "u32", "string", ...; "?" if unknown.

struct GgufValue {
  uint32_t type = 0;
  uint64_t offset = 0; ///< File offset of the value.
  uint64_t u = 0;      ///< Unsigned integers and bool.
  int64_t i = 0;       ///< Signed integers.
  double f = 0;        ///< Floats.
  std::string s;       ///< Strings (raw bytes).
  /// Arrays: element type, declared count and the elements.
  uint32_t elemType = 0;
  uint64_t count = 0;
  std::vector<GgufValue> items;

  bool isInt() const;
  /// The value as an integer if it is one (any width, bool included).
  bool asInt(int64_t &out) const;
};

struct GgufKV {
  std::string key;
  uint64_t offset = 0; ///< File offset of the key.
  GgufValue value;
};

struct GgufTensor {
  std::string name;
  uint64_t infoOffset = 0; ///< File offset of the tensor info.
  std::vector<int64_t> dims;
  uint32_t type = 0;
  uint64_t offset = 0;     ///< Relative to the data section.
  uint64_t fileOffset = 0; ///< Absolute (0 if it overflows).
  uint64_t elements = 0;
  uint64_t bytes = 0;      ///< 0 if the size is not known.
  bool sizeKnown = false;
  /// Unknown ggml type: `bytes` is the distance to the next tensor's data
  /// (or the file end), not computed from the type.
  bool sizeInferred = false;
};

struct GgmlTypeInfo {
  uint32_t id;
  const char *name;
  uint32_t blockSize; ///< Elements per block.
  uint32_t typeSize;  ///< Bytes per block.
};
/// nullptr for an id that is no (current) ggml type.
const GgmlTypeInfo *ggmlType(uint32_t id);

struct GgufFile {
  uint32_t version = 0;
  bool bigEndian = false;
  uint64_t tensorCount = 0, kvCount = 0;
  std::vector<GgufKV> kv;
  std::vector<GgufTensor> tensors;
  uint64_t alignment = 32;
  uint64_t dataStart = 0; ///< File offset of the data section.
  uint64_t fileSize = 0;
  /// False if parsing had to stop (the rest of the file is unknown).
  bool complete = false;
  std::vector<Finding> findings;

  const GgufValue *get(llvm::StringRef key) const;
  std::string getString(llvm::StringRef key) const;
  std::string architecture() const { return getString("general.architecture"); }
};

/// True if the bytes start with the GGUF magic.
bool isGguf(llvm::ArrayRef<uint8_t> data);
GgufFile parseGguf(llvm::ArrayRef<uint8_t> data);

/// A value for display: scalars as text, arrays as "[n x type] first, ...".
std::string ggufValueText(const GgufValue &v, size_t maxItems = 8,
                          size_t maxString = 120);

/// The chat templates: ("default" or the name after
/// tokenizer.chat_template., text).
std::vector<std::pair<std::string, std::string>>
ggufChatTemplates(const GgufFile &g);

/// Layer structure drawn from the tensor names.
struct GgufLayer {
  /// The layer stack: "" for blk.N, "v." for v.blk.N (vision), ...
  std::string stack;
  int index = -1;                ///< -1 for the tensors outside blk.N.
  std::vector<const GgufTensor *> tensors;
  std::string signature;         ///< Sorted tensor suffixes.
};
struct GgufStructure {
  /// Every stack's layers, by stack then index.
  std::vector<GgufLayer> layers;
  GgufLayer globals;             ///< token_embd, output_norm, output, ...
  /// Quantization mix: type name -> (tensors, bytes).
  std::vector<std::tuple<std::string, uint64_t, uint64_t>> typeMix;
  uint64_t parameters = 0, bytes = 0;
  unsigned expertTensors = 0;    ///< *_exps tensors (MoE).
  /// The most common layer signature per stack.
  std::map<std::string, std::string> commonSignature;
};
GgufStructure ggufStructure(const GgufFile &g);

/// Tokenizer summary and suspicious tokens.
struct GgufTokenizer {
  std::string model, pre;
  uint64_t tokens = 0, merges = 0;
  /// Special token ids by role (bos, eos, unknown, padding, ...).
  std::vector<std::tuple<std::string, int64_t, std::string>> special;
  /// Tokens of type control (3) or user defined (4): id, type, text.
  std::vector<std::tuple<int64_t, int, std::string>> added;
  /// Tokens that look like hidden control sequences: id, text, why.
  std::vector<std::tuple<int64_t, std::string, std::string>> suspicious;
};
GgufTokenizer ggufTokenizer(const GgufFile &g);

void printGgufSummary(const GgufFile &g, llvm::raw_ostream &os);
void printGgufMetadata(const GgufFile &g, llvm::raw_ostream &os,
                       size_t maxItems = 8);
void printGgufTensors(const GgufFile &g, llvm::raw_ostream &os);
void printGgufStructure(const GgufFile &g, llvm::raw_ostream &os);
void printGgufTokenizer(const GgufFile &g, llvm::raw_ostream &os);

} // namespace kraftwerk::ml

#endif
