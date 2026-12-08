//===- Gguf.cpp - GGUF (llama.cpp / ggml) model files ---------------------===//
//
// Layout (all little endian unless the version reads byte-swapped):
//   "GGUF", u32 version, tensor count, key/value count (u32 in v1, u64 after)
//   key/value pairs: string key, u32 type, value
//   tensor infos: string name, u32 n_dims, dims (u32 in v1, u64 after),
//                 u32 ggml type, u64 offset into the data section
//   padding to general.alignment (default 32), then the tensor data.
// Strings are a length (u32 in v1, u64 after) and bytes, arrays an element
// type, a count and the elements.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/ML/Gguf.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/MathExtras.h"

#include <algorithm>
#include <cstring>
#include <map>
#include <set>

using namespace llvm;

namespace kraftwerk::ml {

const char *ggufTypeName(uint32_t t) {
  static const char *names[] = {"u8",  "i8",     "u16",   "i16", "u32",
                                "i32", "f32",    "bool",  "string",
                                "array", "u64", "i64", "f64"};
  return t < std::size(names) ? names[t] : "?";
}

namespace {
// ggml.h's type table (removed ids absent). Sizes are those of the block
// structs in ggml-common.h.
constexpr GgmlTypeInfo kGgmlTypes[] = {
    {0, "F32", 1, 4},         {1, "F16", 1, 2},
    {2, "Q4_0", 32, 18},      {3, "Q4_1", 32, 20},
    {6, "Q5_0", 32, 22},      {7, "Q5_1", 32, 24},
    {8, "Q8_0", 32, 34},      {9, "Q8_1", 32, 36},
    {10, "Q2_K", 256, 84},    {11, "Q3_K", 256, 110},
    {12, "Q4_K", 256, 144},   {13, "Q5_K", 256, 176},
    {14, "Q6_K", 256, 210},   {15, "Q8_K", 256, 292},
    {16, "IQ2_XXS", 256, 66}, {17, "IQ2_XS", 256, 74},
    {18, "IQ3_XXS", 256, 98}, {19, "IQ1_S", 256, 50},
    {20, "IQ4_NL", 32, 18},   {21, "IQ3_S", 256, 110},
    {22, "IQ2_S", 256, 82},   {23, "IQ4_XS", 256, 136},
    {24, "I8", 1, 1},         {25, "I16", 1, 2},
    {26, "I32", 1, 4},        {27, "I64", 1, 8},
    {28, "F64", 1, 8},        {29, "IQ1_M", 256, 56},
    {30, "BF16", 1, 2},       {34, "TQ1_0", 256, 54},
    {35, "TQ2_0", 256, 66},   {39, "MXFP4", 32, 17},
};
} // namespace

const GgmlTypeInfo *ggmlType(uint32_t id) {
  for (const GgmlTypeInfo &t : kGgmlTypes)
    if (t.id == id)
      return &t;
  return nullptr;
}

bool GgufValue::isInt() const {
  switch (GgufType(type)) {
  case GgufType::UInt8: case GgufType::Int8: case GgufType::UInt16:
  case GgufType::Int16: case GgufType::UInt32: case GgufType::Int32:
  case GgufType::UInt64: case GgufType::Int64: case GgufType::Bool:
    return true;
  default:
    return false;
  }
}

bool GgufValue::asInt(int64_t &out) const {
  switch (GgufType(type)) {
  case GgufType::UInt8: case GgufType::UInt16: case GgufType::UInt32:
  case GgufType::Bool:
    out = int64_t(u);
    return true;
  case GgufType::UInt64:
    if (u > uint64_t(INT64_MAX))
      return false;
    out = int64_t(u);
    return true;
  case GgufType::Int8: case GgufType::Int16: case GgufType::Int32:
  case GgufType::Int64:
    out = i;
    return true;
  default:
    return false;
  }
}

const GgufValue *GgufFile::get(StringRef key) const {
  for (const GgufKV &e : kv)
    if (e.key == key)
      return &e.value;
  return nullptr;
}

std::string GgufFile::getString(StringRef key) const {
  const GgufValue *v = get(key);
  return v && v->type == uint32_t(GgufType::String) ? v->s : "";
}

bool isGguf(ArrayRef<uint8_t> d) {
  return d.size() >= 4 && std::memcmp(d.data(), "GGUF", 4) == 0;
}

namespace {

std::string hexOff(uint64_t o) { return formatv("0x{0:x-}", o).str(); }

bool validUtf8(StringRef s) {
  for (size_t i = 0; i < s.size();) {
    uint8_t c = s[i];
    unsigned len = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2
                               : (c & 0xF0) == 0xE0 ? 3
                               : (c & 0xF8) == 0xF0 ? 4 : 0;
    if (!len || i + len > s.size())
      return false;
    for (unsigned k = 1; k < len; ++k)
      if ((uint8_t(s[i + k]) & 0xC0) != 0x80)
        return false;
    i += len;
  }
  return true;
}

class Parser {
public:
  Parser(ArrayRef<uint8_t> d) : d(d) { g.fileSize = d.size(); }
  GgufFile run();

private:
  ArrayRef<uint8_t> d;
  GgufFile g;
  uint64_t pos = 0;
  std::map<uint32_t, unsigned> unknownTypes; ///< ggml type -> tensors
  bool v1 = false;
  static constexpr size_t kMaxStoredItems = 1 << 22;

  void finding(uint64_t off, Severity s, const Twine &msg) {
    g.findings.push_back({off, s, msg.str()});
  }
  bool can(uint64_t n) const { return n <= d.size() - pos; }
  uint64_t rd(unsigned n) {
    uint64_t v = 0;
    if (g.bigEndian)
      for (unsigned k = 0; k < n; ++k)
        v = (v << 8) | d[pos + k];
    else
      for (unsigned k = 0; k < n; ++k)
        v |= uint64_t(d[pos + k]) << (8 * k);
    pos += n;
    return v;
  }
  /// A length or count: u32 in v1, u64 after.
  bool readCount(uint64_t &out, const Twine &what) {
    unsigned n = v1 ? 4 : 8;
    if (!can(n)) {
      finding(pos, Severity::Error, what + ": file ends");
      return false;
    }
    out = rd(n);
    return true;
  }
  bool readString(std::string &out, const Twine &what) {
    uint64_t at = pos, len;
    if (!readCount(len, what + " length"))
      return false;
    if (!can(len)) {
      finding(at, Severity::Error,
              what + formatv(": length {0} runs past the end of the file "
                             "({1} bytes left)",
                             len, d.size() - pos));
      return false;
    }
    out.assign(reinterpret_cast<const char *>(d.data() + pos), len);
    pos += len;
    return true;
  }
  static uint64_t minSize(uint32_t type, bool v1) {
    switch (GgufType(type)) {
    case GgufType::UInt8: case GgufType::Int8: case GgufType::Bool:
      return 1;
    case GgufType::UInt16: case GgufType::Int16:
      return 2;
    case GgufType::UInt32: case GgufType::Int32: case GgufType::Float32:
      return 4;
    case GgufType::UInt64: case GgufType::Int64: case GgufType::Float64:
      return 8;
    case GgufType::String:
      return v1 ? 4 : 8;
    case GgufType::Array:
      return v1 ? 8 : 12;
    }
    return 0;
  }
  bool readValue(GgufValue &v, uint32_t type, const std::string &key,
                 unsigned depth, bool store = true);
  void checkConsistency();
};

bool Parser::readValue(GgufValue &v, uint32_t type, const std::string &key,
                       unsigned depth, bool store) {
  v.type = type;
  v.offset = pos;
  uint64_t sz = minSize(type, v1);
  if (!sz) {
    finding(pos, Severity::Error,
            formatv("{0}: unknown value type {1}: the rest cannot be read",
                    key, type));
    return false;
  }
  auto need = [&](uint64_t n) {
    if (can(n))
      return true;
    finding(pos, Severity::Error, key + ": value runs past the end of the file");
    return false;
  };
  switch (GgufType(type)) {
  case GgufType::UInt8: case GgufType::UInt16: case GgufType::UInt32:
  case GgufType::UInt64:
    if (!need(sz))
      return false;
    v.u = rd(unsigned(sz));
    return true;
  case GgufType::Bool:
    if (!need(1))
      return false;
    v.u = rd(1);
    if (v.u > 1)
      finding(v.offset, Severity::Info,
              formatv("{0}: bool stored as {1}", key, v.u));
    return true;
  case GgufType::Int8: case GgufType::Int16: case GgufType::Int32:
  case GgufType::Int64: {
    if (!need(sz))
      return false;
    uint64_t raw = rd(unsigned(sz));
    v.i = sz == 8 ? int64_t(raw) : SignExtend64(raw, unsigned(sz * 8));
    return true;
  }
  case GgufType::Float32: {
    if (!need(4))
      return false;
    uint32_t raw = uint32_t(rd(4));
    float f;
    std::memcpy(&f, &raw, 4);
    v.f = f;
    return true;
  }
  case GgufType::Float64: {
    if (!need(8))
      return false;
    uint64_t raw = rd(8);
    std::memcpy(&v.f, &raw, 8);
    return true;
  }
  case GgufType::String:
    return readString(v.s, key);
  case GgufType::Array: {
    if (!need(4))
      return false;
    v.elemType = uint32_t(rd(4));
    if (!readCount(v.count, key + ": array count"))
      return false;
    uint64_t es = minSize(v.elemType, v1);
    if (!es) {
      finding(v.offset, Severity::Error,
              formatv("{0}: array of unknown element type {1}", key,
                      v.elemType));
      return false;
    }
    if (v.count > (d.size() - pos) / es) {
      finding(v.offset, Severity::Error,
              formatv("{0}: array of {1} {2} cannot fit in the {3} bytes "
                      "left",
                      key, v.count, ggufTypeName(v.elemType), d.size() - pos));
      return false;
    }
    if (v.elemType == uint32_t(GgufType::Array)) {
      if (depth == 0)
        finding(v.offset, Severity::Warning,
                key + ": nested array (llama.cpp rejects nested arrays)");
      if (depth >= 8) {
        finding(v.offset, Severity::Error,
                key + ": arrays nested more than 8 deep");
        return false;
      }
    }
    for (uint64_t k = 0; k < v.count; ++k) {
      GgufValue e;
      bool keep = store && v.items.size() < kMaxStoredItems;
      if (!readValue(e, v.elemType, key, depth + 1, keep))
        return false;
      if (keep)
        v.items.push_back(std::move(e));
    }
    if (store && v.items.size() < v.count)
      finding(v.offset, Severity::Info,
              formatv("{0}: only the first {1} of {2} elements kept", key,
                      v.items.size(), v.count));
    return true;
  }
  }
  return false;
}

GgufFile Parser::run() {
  if (d.size() < 8) {
    finding(0, Severity::Error, "GGUF header truncated");
    return std::move(g);
  }
  pos = 4;
  uint32_t le = uint32_t(rd(4));
  uint32_t be = byteswap(le);
  if (le >= 1 && le <= 3) {
    g.version = le;
  } else if (be >= 1 && be <= 3) {
    g.version = be;
    g.bigEndian = true;
    finding(4, Severity::Info, "big-endian GGUF");
  } else {
    g.version = le;
    finding(4, Severity::Error,
            formatv("unknown GGUF version {0}: parsed as version 3", le));
  }
  v1 = g.version == 1;
  if (!readCount(g.tensorCount, "tensor count") ||
      !readCount(g.kvCount, "key/value count"))
    return std::move(g);
  uint64_t minKV = v1 ? 9 : 13, minTensor = v1 ? 20 : 24;
  if (g.kvCount > (d.size() - pos) / minKV) {
    finding(v1 ? 12 : 16, Severity::Error,
            formatv("key/value count {0} cannot fit in the file", g.kvCount));
    return std::move(g);
  }
  if (g.tensorCount > (d.size() - pos) / minTensor) {
    finding(8, Severity::Error,
            formatv("tensor count {0} cannot fit in the file", g.tensorCount));
    return std::move(g);
  }

  StringMap<uint64_t> keys;
  for (uint64_t k = 0; k < g.kvCount; ++k) {
    GgufKV e;
    e.offset = pos;
    if (!readString(e.key, formatv("key {0}", k)))
      return std::move(g);
    if (e.key.empty())
      finding(e.offset, Severity::Warning, formatv("key {0} is empty", k));
    else if (!validUtf8(e.key))
      finding(e.offset, Severity::Warning,
              "key " + pyStrRepr(e.key, 60) + " is not valid UTF-8");
    auto [it, fresh] = keys.try_emplace(e.key, e.offset);
    if (!fresh)
      finding(e.offset, Severity::Error,
              formatv("duplicate key {0} (first at {1}): llama.cpp rejects "
                      "the file, other readers keep one of them",
                      e.key, hexOff(it->second)));
    if (!can(4)) {
      finding(pos, Severity::Error, e.key + ": value type: file ends");
      return std::move(g);
    }
    uint32_t type = uint32_t(rd(4));
    if (!readValue(e.value, type, e.key, 0))
      return std::move(g);
    g.kv.push_back(std::move(e));
  }

  // general.alignment: a u32 power of two.
  for (const GgufKV &e : g.kv) {
    if (e.key != "general.alignment")
      continue;
    int64_t a = 0;
    if (e.value.type != uint32_t(GgufType::UInt32)) {
      finding(e.offset, Severity::Error,
              formatv("general.alignment has type {0}, llama.cpp requires "
                      "u32",
                      ggufTypeName(e.value.type)));
      if (!e.value.asInt(a))
        break;
    } else {
      a = int64_t(e.value.u);
    }
    if (a <= 0 || !isPowerOf2_64(uint64_t(a))) {
      finding(e.offset, Severity::Error,
              formatv("general.alignment {0} is not a power of two: "
                      "default 32 used",
                      a));
    } else {
      g.alignment = uint64_t(a);
    }
    break;
  }

  StringMap<uint64_t> names;
  for (uint64_t k = 0; k < g.tensorCount; ++k) {
    GgufTensor t;
    t.infoOffset = pos;
    if (!readString(t.name, formatv("tensor {0} name", k)))
      return std::move(g);
    std::string label = "tensor " + (t.name.empty() ? std::to_string(k)
                                                    : pyStrRepr(t.name, 60));
    if (t.name.empty())
      finding(t.infoOffset, Severity::Warning, label + ": empty name");
    if (t.name.size() >= 64)
      finding(t.infoOffset, Severity::Error,
              label + formatv(": name of {0} bytes (llama.cpp rejects 64 or "
                              "more)",
                              t.name.size()));
    auto [it, fresh] = names.try_emplace(t.name, t.infoOffset);
    if (!fresh)
      finding(t.infoOffset, Severity::Error,
              label + ": duplicate tensor name (first at " +
                  hexOff(it->second) + ")");
    if (!can(4)) {
      finding(pos, Severity::Error, label + ": file ends");
      return std::move(g);
    }
    uint64_t dimsAt = pos;
    uint32_t nDims = uint32_t(rd(4));
    unsigned ds = v1 ? 4 : 8;
    if (nDims > 4)
      finding(dimsAt, Severity::Error,
              label + formatv(": {0} dimensions (GGML_MAX_DIMS is 4)", nDims));
    if (uint64_t(nDims) * ds > d.size() - pos) {
      finding(dimsAt, Severity::Error,
              label + ": dimensions run past the end of the file");
      return std::move(g);
    }
    bool sizeOk = true;
    uint64_t elements = 1;
    for (uint32_t j = 0; j < nDims; ++j) {
      uint64_t raw = rd(ds);
      if (raw > uint64_t(INT64_MAX)) {
        finding(dimsAt, Severity::Error,
                label + formatv(": dimension {0} is negative", j));
        sizeOk = false;
        t.dims.push_back(-1);
        continue;
      }
      t.dims.push_back(int64_t(raw));
      if (sizeOk && raw && elements > uint64_t(INT64_MAX) / raw) {
        finding(dimsAt, Severity::Error,
                label + ": element count overflows int64");
        sizeOk = false;
      }
      if (sizeOk)
        elements *= raw;
    }
    if (!can(12)) {
      finding(pos, Severity::Error, label + ": file ends");
      return std::move(g);
    }
    uint64_t typeAt = pos;
    t.type = uint32_t(rd(4));
    t.offset = rd(8);
    const GgmlTypeInfo *ti = ggmlType(t.type);
    bool dimsOk = sizeOk;
    if (!ti && unknownTypes[t.type]++) {
      sizeOk = false; // reported at its first tensor
    } else if (!ti) {
      // A ggml type newer than this table, or a fork's own: llama.cpp of
      // that fork loads it, mainline does not.
      finding(typeAt, Severity::Warning,
              label + formatv(": unknown ggml type {0} (newer than this "
                              "table, or a fork's own type): its size is "
                              "taken from where the next tensor starts",
                              t.type));
      sizeOk = false;
    }
    if (sizeOk && ti && !t.dims.empty() && t.dims[0] % ti->blockSize) {
      finding(dimsAt, Severity::Error,
              label + formatv(": first dimension {0} is not a multiple of "
                              "the {1} block size {2}",
                              t.dims[0], ti->name, ti->blockSize));
      sizeOk = false;
    }
    if (sizeOk && ti) {
      uint64_t blocks = elements / ti->blockSize;
      if (blocks > UINT64_MAX / ti->typeSize ||
          blocks * ti->typeSize > uint64_t(INT64_MAX)) {
        finding(dimsAt, Severity::Error, label + ": byte size overflows");
        sizeOk = false;
      } else {
        t.bytes = blocks * ti->typeSize;
      }
    }
    t.elements = sizeOk || (dimsOk && !ti) ? elements : 0;
    t.sizeKnown = sizeOk;
    if (t.offset % g.alignment)
      finding(typeAt + 4, Severity::Error,
              label + formatv(": offset {0} is not a multiple of the "
                              "alignment {1}",
                              hexOff(t.offset), g.alignment));
    g.tensors.push_back(std::move(t));
  }

  for (auto &[type, n] : unknownTypes)
    if (n > 1)
      finding(g.tensors.empty() ? pos : g.tensors.front().infoOffset,
              Severity::Info,
              formatv("{0} tensors have the unknown ggml type {1}", n, type));
  uint64_t infosEnd = pos;
  g.dataStart = alignTo(infosEnd, g.alignment);
  if (g.dataStart > d.size()) {
    if (!g.tensors.empty())
      finding(infosEnd, Severity::Error,
              "the data section starts past the end of the file");
    g.dataStart = d.size();
  } else {
    for (uint64_t k = infosEnd; k < g.dataStart; ++k)
      if (d[k]) {
        finding(k, Severity::Info,
                "padding before the data section is not zero");
        break;
      }
  }

  // Unknown types: the size is the gap to the next tensor in the file.
  {
    std::vector<std::pair<uint64_t, GgufTensor *>> order;
    for (GgufTensor &t : g.tensors)
      if (t.offset <= UINT64_MAX - g.dataStart)
        order.push_back({t.offset, &t});
    std::stable_sort(order.begin(), order.end(),
                     [](auto &a, auto &b) { return a.first < b.first; });
    uint64_t dataSize = d.size() - g.dataStart;
    for (size_t k = 0; k < order.size(); ++k) {
      GgufTensor &t = *order[k].second;
      if (t.sizeKnown || ggmlType(t.type) || !t.elements || t.offset > dataSize)
        continue;
      uint64_t next = dataSize;
      for (size_t j = k + 1; j < order.size(); ++j)
        if (order[j].first > t.offset) {
          next = std::min(order[j].first, dataSize);
          break;
        }
      t.bytes = next - t.offset;
      t.sizeInferred = true;
    }
  }

  // Tensor placement: in the file, no overlaps, llama.cpp's exact layout.
  uint64_t expected = 0;
  unsigned layoutMismatch = 0;
  std::vector<std::pair<uint64_t, const GgufTensor *>> placed;
  for (GgufTensor &t : g.tensors) {
    std::string label = "tensor " + pyStrRepr(t.name, 60);
    if (t.offset > UINT64_MAX - g.dataStart) {
      finding(t.infoOffset, Severity::Error, label + ": offset overflows");
      continue;
    }
    t.fileOffset = g.dataStart + t.offset;
    if (t.sizeKnown) {
      if (t.fileOffset > d.size() || t.bytes > d.size() - t.fileOffset)
        finding(t.infoOffset, Severity::Error,
                label + formatv(": data [{0}, +{1}) runs past the end of the "
                                "file",
                                hexOff(t.fileOffset), t.bytes));
      else
        placed.push_back({t.fileOffset, &t});
      if (t.offset != expected && layoutMismatch++ == 0)
        finding(t.infoOffset, Severity::Warning,
                label + formatv(": offset {0}, llama.cpp expects {1} "
                                "(tensors back to back in info order, padded "
                                "to the alignment): llama.cpp rejects the "
                                "file, other readers do not",
                                hexOff(t.offset), hexOff(expected)));
      expected = alignTo(expected + t.bytes, g.alignment);
    } else if (t.sizeInferred) {
      // Its padded size is unknown: continue from the next tensor.
      placed.push_back({t.fileOffset, &t});
      if (t.offset != expected && layoutMismatch++ == 0)
        finding(t.infoOffset, Severity::Warning,
                label + formatv(": offset {0}, llama.cpp expects {1}",
                                hexOff(t.offset), hexOff(expected)));
      expected = t.offset + t.bytes;
    }
  }
  if (layoutMismatch > 1)
    finding(g.dataStart, Severity::Info,
            formatv("{0} tensors off llama.cpp's layout", layoutMismatch));
  std::sort(placed.begin(), placed.end(),
            [](auto &a, auto &b) { return a.first < b.first; });
  uint64_t lastEnd = g.dataStart;
  const GgufTensor *lastT = nullptr;
  for (auto &[off, t] : placed) {
    if (lastT && off < lastEnd && t->bytes)
      finding(t->infoOffset, Severity::Error,
              "tensor " + pyStrRepr(t->name, 60) + " overlaps tensor " +
                  pyStrRepr(lastT->name, 60));
    if (off + t->bytes >= lastEnd) {
      lastEnd = off + t->bytes;
      lastT = t;
    }
  }
  uint64_t paddedEnd = std::min<uint64_t>(alignTo(lastEnd, g.alignment), d.size());
  bool allSized = std::all_of(g.tensors.begin(), g.tensors.end(),
                              [](const GgufTensor &t) {
                                return t.sizeKnown || t.sizeInferred;
                              });
  if (allSized && d.size() > paddedEnd &&
      (!g.tensors.empty() || d.size() > g.dataStart))
    finding(paddedEnd, Severity::Warning,
            formatv("{0} bytes after the last tensor belong to nothing",
                    d.size() - paddedEnd));
  g.complete = true;
  checkConsistency();
  return std::move(g);
}

void Parser::checkConsistency() {
  std::string arch = g.architecture();
  auto at = [&](StringRef key) -> uint64_t {
    for (const GgufKV &e : g.kv)
      if (e.key == key)
        return e.offset;
    return 0;
  };
  auto intKey = [&](const std::string &key, int64_t &out) {
    const GgufValue *v = g.get(key);
    return v && v->asInt(out);
  };
  // Split files (gguf-split): shards after the first hold split.* keys
  // and tensors only.
  int64_t splitNo = 0;
  bool shard = intKey("split.no", splitNo) && splitNo > 0;
  if (arch.empty() && !shard)
    finding(0, Severity::Warning,
            "no general.architecture: llama.cpp cannot pick a model graph");
  const GgufTensor *embd = nullptr;
  std::set<int64_t> blocks;
  for (const GgufTensor &t : g.tensors) {
    if (t.name == "token_embd.weight")
      embd = &t;
    StringRef n = t.name;
    if (n.consume_front("blk.")) {
      int64_t b;
      StringRef num = n.take_until([](char c) { return c == '.'; });
      if (!num.getAsInteger(10, b))
        blocks.insert(b);
    }
  }
  int64_t v;
  if (!arch.empty() && intKey(arch + ".block_count", v)) {
    int64_t found = blocks.empty() ? 0 : *blocks.rbegin() + 1;
    if (!blocks.empty() && (v != found || int64_t(blocks.size()) != v))
      finding(at(arch + ".block_count"), Severity::Warning,
              formatv("{0}.block_count is {1}, the tensors have {2} blocks "
                      "(blk.0 to blk.{3})",
                      arch, v, blocks.size(), found - 1));
  }
  if (!arch.empty() && embd && embd->dims.size() >= 2 &&
      intKey(arch + ".embedding_length", v) && v != embd->dims[0])
    finding(at(arch + ".embedding_length"), Severity::Warning,
            formatv("{0}.embedding_length is {1}, token_embd.weight has {2}",
                    arch, v, embd->dims[0]));
  int64_t heads;
  if (!arch.empty() && intKey(arch + ".embedding_length", v) &&
      intKey(arch + ".attention.head_count", heads) &&
      (heads <= 0 || v % heads))
    finding(at(arch + ".attention.head_count"), Severity::Warning,
            formatv("{0}.attention.head_count {1} does not divide the "
                    "embedding length {2}",
                    arch, heads, v));
  const GgufValue *tokens = g.get("tokenizer.ggml.tokens");
  uint64_t vocab = tokens && tokens->type == uint32_t(GgufType::Array)
                       ? tokens->count
                       : 0;
  if (tokens && embd && embd->dims.size() >= 2 &&
      int64_t(vocab) != embd->dims[1])
    finding(at("tokenizer.ggml.tokens"), Severity::Warning,
            formatv("{0} tokens, token_embd.weight has {1} rows: llama.cpp "
                    "rejects the shape",
                    vocab, embd->dims[1]));
  for (const char *k : {"tokenizer.ggml.scores", "tokenizer.ggml.token_type"}) {
    const GgufValue *a = g.get(k);
    if (a && tokens && a->type == uint32_t(GgufType::Array) &&
        a->count != vocab)
      finding(at(k), Severity::Warning,
              formatv("{0} has {1} entries for {2} tokens", k, a->count,
                      vocab));
  }
  if (tokens)
    for (const GgufKV &e : g.kv) {
      StringRef k = e.key;
      if (!k.starts_with("tokenizer.ggml.") || !k.ends_with("_token_id"))
        continue;
      int64_t id;
      if (e.value.asInt(id) && (id < 0 || uint64_t(id) >= vocab))
        finding(e.offset, Severity::Error,
                formatv("{0} is {1}, outside the {2} tokens", e.key, id,
                        vocab));
    }
  int64_t experts;
  if (!arch.empty() && intKey(arch + ".expert_count", experts))
    for (const GgufTensor &t : g.tensors)
      if (StringRef(t.name).contains("_exps.") && t.dims.size() >= 3 &&
          t.dims[2] != experts) {
        finding(t.infoOffset, Severity::Warning,
                formatv("{0} has {1} experts, {2}.expert_count is {3}",
                        t.name, t.dims[2], arch, experts));
        break;
      }
  for (const GgufKV &e : g.kv)
    if (StringRef(e.key).starts_with("tokenizer.chat_template") &&
        e.value.type != uint32_t(GgufType::String) &&
        e.key != "tokenizer.chat_templates")
      finding(e.offset, Severity::Warning, e.key + " is not a string");
}

} // namespace

GgufFile parseGguf(ArrayRef<uint8_t> data) {
  GgufFile g = Parser(data).run();
  // Suspicious tokens are findings too.
  uint64_t at = 0;
  for (const GgufKV &e : g.kv)
    if (e.key == "tokenizer.ggml.tokens")
      at = e.value.offset;
  GgufTokenizer t = ggufTokenizer(g);
  for (size_t k = 0; k < t.suspicious.size() && k < 20; ++k) {
    auto &[id, text, why] = t.suspicious[k];
    g.findings.push_back({at, Severity::Warning,
                          formatv("token {0} {1}: {2}", id,
                                  pyStrRepr(text, 60), why)});
  }
  if (t.suspicious.size() > 20)
    g.findings.push_back({at, Severity::Info,
                          formatv("{0} more suspicious tokens",
                                  t.suspicious.size() - 20)});
  return g;
}

std::string ggufValueText(const GgufValue &v, size_t maxItems,
                          size_t maxString) {
  switch (GgufType(v.type)) {
  case GgufType::UInt8: case GgufType::UInt16: case GgufType::UInt32:
  case GgufType::UInt64:
    return std::to_string(v.u);
  case GgufType::Int8: case GgufType::Int16: case GgufType::Int32:
  case GgufType::Int64:
    return std::to_string(v.i);
  case GgufType::Bool:
    return v.u ? "true" : "false";
  case GgufType::Float32: case GgufType::Float64: {
    PickleArg a;
    a.type = PickleArg::Type::Float;
    a.f = v.f;
    return displayArg(a);
  }
  case GgufType::String:
    return pyStrRepr(v.s, maxString);
  case GgufType::Array: {
    std::string s = formatv("[{0} x {1}]", v.count, ggufTypeName(v.elemType));
    for (size_t k = 0; k < v.items.size() && k < maxItems; ++k)
      s += (k ? ", " : " ") + ggufValueText(v.items[k], 4, 40);
    if (v.count > maxItems && maxItems)
      s += ", ...";
    return s;
  }
  }
  return "?";
}

std::vector<std::pair<std::string, std::string>>
ggufChatTemplates(const GgufFile &g) {
  std::vector<std::pair<std::string, std::string>> out;
  for (const GgufKV &e : g.kv) {
    StringRef k = e.key;
    if (e.value.type != uint32_t(GgufType::String))
      continue;
    if (k == "tokenizer.chat_template")
      out.push_back({"default", e.value.s});
    else if (k.consume_front("tokenizer.chat_template."))
      out.push_back({k.str(), e.value.s});
  }
  return out;
}

/// "blk.N." at the start of the name or after a '.' ("v.blk.3.ffn_up"):
/// the stack prefix, the index and the rest.
static bool splitLayerName(StringRef name, std::string &stack, int &index,
                           StringRef &rest) {
  for (size_t p = name.find("blk."); p != StringRef::npos;
       p = name.find("blk.", p + 1)) {
    if (p && name[p - 1] != '.')
      continue;
    StringRef n = name.substr(p + 4);
    StringRef num = n.take_while(isDigit);
    if (num.empty() || num.getAsInteger(10, index) || index < 0 ||
        !n.drop_front(num.size()).starts_with("."))
      continue;
    stack = name.take_front(p).str();
    rest = n.drop_front(num.size() + 1);
    return true;
  }
  return false;
}

GgufStructure ggufStructure(const GgufFile &g) {
  GgufStructure s;
  std::map<std::pair<std::string, int>, GgufLayer> layers;
  std::map<std::string, std::pair<uint64_t, uint64_t>> mix;
  for (const GgufTensor &t : g.tensors) {
    const GgmlTypeInfo *ti = ggmlType(t.type);
    auto &m = mix[ti ? ti->name : formatv("type {0}", t.type).str()];
    ++m.first;
    m.second += t.bytes;
    s.parameters += t.elements;
    s.bytes += t.bytes;
    if (StringRef(t.name).contains("_exps"))
      ++s.expertTensors;
    std::string stack;
    int b;
    StringRef rest;
    if (splitLayerName(t.name, stack, b, rest)) {
      GgufLayer &l = layers[{stack, b}];
      l.stack = stack;
      l.index = b;
      l.tensors.push_back(&t);
      continue;
    }
    s.globals.tensors.push_back(&t);
  }
  std::map<std::string, std::map<std::string, unsigned>> sigCount;
  for (auto &[key, l] : layers) {
    std::vector<std::string> parts;
    for (const GgufTensor *t : l.tensors) {
      std::string stack;
      int b;
      StringRef rest;
      splitLayerName(t->name, stack, b, rest);
      parts.push_back(rest.str());
    }
    std::sort(parts.begin(), parts.end());
    l.signature = join(parts, " ");
    ++sigCount[l.stack][l.signature];
    s.layers.push_back(std::move(l));
  }
  for (auto &[stack, counts] : sigCount) {
    unsigned best = 0;
    for (auto &[sig, c] : counts)
      if (c > best) {
        best = c;
        s.commonSignature[stack] = sig;
      }
  }
  for (auto &[name, m] : mix)
    s.typeMix.push_back({name, m.first, m.second});
  std::sort(s.typeMix.begin(), s.typeMix.end(),
            [](auto &a, auto &b) { return std::get<2>(a) > std::get<2>(b); });
  return s;
}

GgufTokenizer ggufTokenizer(const GgufFile &g) {
  GgufTokenizer t;
  t.model = g.getString("tokenizer.ggml.model");
  t.pre = g.getString("tokenizer.ggml.pre");
  const GgufValue *tokens = g.get("tokenizer.ggml.tokens");
  const GgufValue *types = g.get("tokenizer.ggml.token_type");
  const GgufValue *merges = g.get("tokenizer.ggml.merges");
  if (merges && merges->type == uint32_t(GgufType::Array))
    t.merges = merges->count;
  auto text = [&](int64_t id) -> std::string {
    if (!tokens || id < 0 || uint64_t(id) >= tokens->items.size())
      return "";
    return tokens->items[size_t(id)].s;
  };
  if (tokens && tokens->type == uint32_t(GgufType::Array))
    t.tokens = tokens->count;
  for (const GgufKV &e : g.kv) {
    StringRef k = e.key;
    if (k.consume_front("tokenizer.ggml.") && k.consume_back("_token_id")) {
      int64_t id;
      if (e.value.asInt(id))
        t.special.push_back({k.str(), id, text(id)});
    }
  }
  if (!tokens || tokens->elemType != uint32_t(GgufType::String))
    return t;
  for (size_t id = 0; id < tokens->items.size(); ++id) {
    const std::string &s = tokens->items[id].s;
    int type = 1;
    int64_t ty;
    if (types && id < types->items.size() && types->items[id].asInt(ty))
      type = int(ty);
    if ((type == 3 || type == 4) && t.added.size() < 4096)
      t.added.push_back({int64_t(id), type, s});
    if (type == 6 || t.suspicious.size() >= 200)
      continue;
    // Invisible and direction-changing characters, C0 controls.
    std::string why;
    for (size_t i = 0; i < s.size() && why.empty(); ++i) {
      uint8_t c = s[i];
      if (c < 0x20 && c != '\t' && c != '\n' && c != '\r')
        why = "control character";
      if (c == 0xE2 && i + 2 < s.size()) {
        uint32_t cp = ((c & 0x0F) << 12) | ((uint8_t(s[i + 1]) & 0x3F) << 6) |
                      (uint8_t(s[i + 2]) & 0x3F);
        if ((cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069))
          why = "bidirectional override";
        else if ((cp >= 0x200B && cp <= 0x200F) || cp == 0x2060)
          why = "zero-width character";
      }
      if (c == 0xEF && i + 2 < s.size() && uint8_t(s[i + 1]) == 0xBB &&
          uint8_t(s[i + 2]) == 0xBF)
        why = "zero-width character (BOM)";
    }
    StringRef r = s;
    if (why.empty() && type == 1 &&
        ((r.starts_with("<|") && r.ends_with("|>") && r.size() > 4) ||
         r == "[INST]" || r == "[/INST]" || r == "<start_of_turn>" ||
         r == "<end_of_turn>"))
      why = "looks like a special marker but is a normal token";
    if (why.empty() && type == 4) {
      unsigned words = 0;
      bool inWord = false;
      for (char c : s) {
        bool letter = isAlpha(c);
        if (letter && !inWord)
          ++words;
        inWord = letter;
      }
      if (words >= 4)
        why = "user-defined token holding text (an instruction hidden in "
              "one token?)";
    }
    if (!why.empty())
      t.suspicious.push_back({int64_t(id), s, why});
  }
  return t;
}

//===----------------------------------------------------------------------===//
// Printing
//===----------------------------------------------------------------------===//

namespace {
std::string shape(const GgufTensor &t) {
  std::string s = "[";
  for (size_t k = 0; k < t.dims.size(); ++k)
    s += (k ? ", " : "") + std::to_string(t.dims[k]);
  return s + "]";
}
std::string humanBytes(uint64_t b) {
  const char *u[] = {"B", "KiB", "MiB", "GiB", "TiB"};
  double v = double(b);
  unsigned k = 0;
  while (v >= 1024 && k < 4) {
    v /= 1024;
    ++k;
  }
  return k ? formatv("{0:f2} {1}", v, u[k]).str() : formatv("{0} B", b).str();
}
} // namespace

void printGgufSummary(const GgufFile &g, raw_ostream &os) {
  os << "gguf version: " << g.version << (g.bigEndian ? " (big endian)" : "")
     << "\n";
  os << "tensors: " << g.tensorCount << ", metadata keys: " << g.kvCount
     << "\n";
  std::string arch = g.architecture();
  if (!arch.empty())
    os << "architecture: " << arch << "\n";
  std::string name = g.getString("general.name");
  if (!name.empty())
    os << "name: " << pyStrRepr(name, 80) << "\n";
  os << "alignment: " << g.alignment << ", data at 0x"
     << format_hex_no_prefix(g.dataStart, 1) << "\n";
  GgufStructure s = ggufStructure(g);
  os << "parameters: " << s.parameters << " (" << humanBytes(s.bytes)
     << ")\n";
  int64_t no = 0, count = 0;
  if (const GgufValue *v = g.get("split.no"); v && v->asInt(no))
    if (const GgufValue *c = g.get("split.count"); c && c->asInt(count))
      os << "split: shard " << no + 1 << " of " << count << "\n";
  auto templates = ggufChatTemplates(g);
  if (!templates.empty()) {
    os << "chat templates:";
    for (auto &[n, t] : templates)
      os << " " << n << " (" << t.size() << " bytes)";
    os << "\n";
  }
}

void printGgufMetadata(const GgufFile &g, raw_ostream &os, size_t maxItems) {
  for (const GgufKV &e : g.kv)
    os << formatv("{0,-8} {1,-40} {2,-7} {3}\n",
                  formatv("{0:x-8}", e.offset).str(), e.key,
                  e.value.type == uint32_t(GgufType::Array)
                      ? std::string("array")
                      : ggufTypeName(e.value.type),
                  ggufValueText(e.value, maxItems));
}

void printGgufTensors(const GgufFile &g, raw_ostream &os) {
  for (const GgufTensor &t : g.tensors) {
    const GgmlTypeInfo *ti = ggmlType(t.type);
    double bpw = t.elements ? 8.0 * double(t.bytes) / double(t.elements) : 0;
    os << formatv("{0,-40} {1,-24} {2,-8} {3,12} {4,10}  bpw {5:f2}\n",
                  t.name, shape(t),
                  ti ? std::string(ti->name) : formatv("?{0}", t.type).str(),
                  t.sizeKnown      ? std::to_string(t.bytes)
                  : t.sizeInferred ? "~" + std::to_string(t.bytes)
                                   : std::string("?"),
                  formatv("0x{0:x-}", t.fileOffset).str(), bpw);
  }
}

/// "0-3,5,7,...,39 (every 4)" for sorted layer indexes.
static std::string compactIndexes(const std::vector<int> &v) {
  std::string out;
  for (size_t i = 0; i < v.size();) {
    size_t j = i;
    // A run with one step: consecutive, or every k-th with at least 3.
    if (i + 1 < v.size()) {
      int step = v[i + 1] - v[i];
      while (j + 1 < v.size() && v[j + 1] - v[j] == step)
        ++j;
      if (step != 1 && j - i < 3)
        j = i;
    }
    if (!out.empty())
      out += ",";
    if (j == i)
      out += std::to_string(v[i]);
    else if (v[i + 1] - v[i] == 1)
      out += formatv("{0}-{1}", v[i], v[j]).str();
    else
      out += formatv("{0}-{1}/{2}", v[i], v[j], v[i + 1] - v[i]).str();
    i = j + 1;
  }
  return out;
}

static void printNames(const std::vector<std::string> &names, size_t max,
                       raw_ostream &os) {
  for (size_t k = 0; k < names.size() && k < max; ++k)
    os << " " << names[k];
  if (names.size() > max)
    os << " ... (" << names.size() - max << " more)";
}

void printGgufStructure(const GgufFile &g, raw_ostream &os) {
  GgufStructure s = ggufStructure(g);
  std::map<std::string, std::vector<const GgufLayer *>> stacks;
  for (const GgufLayer &l : s.layers)
    stacks[l.stack].push_back(&l);
  if (stacks.empty())
    os << "layers: 0\n";
  for (auto &[stack, ls] : stacks) {
    // Layer kinds: layers with the same tensors.
    std::map<std::string, std::vector<int>> kinds;
    for (const GgufLayer *l : ls)
      kinds[l->signature].push_back(l->index);
    std::string name = stack + "blk";
    os << formatv("layers: {0} ({1}.N)", ls.size(), name);
    if (kinds.size() > 1)
      os << ", " << kinds.size() << " kinds";
    os << "\n";
    const std::string &common = s.commonSignature[stack];
    SmallVector<StringRef, 32> base;
    StringRef(common).split(base, ' ', -1, false);
    std::set<StringRef> baseSet(base.begin(), base.end());
    std::vector<std::string> baseNames(base.begin(), base.end());
    os << formatv("  {0} layers ({1}): {2} tensors:", kinds[common].size(),
                  compactIndexes(kinds[common]), base.size());
    printNames(baseNames, 40, os);
    os << "\n";
    // The other kinds by their difference from the common one.
    std::vector<std::pair<std::string, std::vector<int>>> others;
    for (auto &kv : kinds)
      if (kv.first != common)
        others.push_back(kv);
    std::sort(others.begin(), others.end(), [](auto &a, auto &b) {
      return a.second.size() != b.second.size()
                 ? a.second.size() > b.second.size()
                 : a.second.front() < b.second.front();
    });
    for (auto &[sig, idx] : others) {
      SmallVector<StringRef, 32> parts;
      StringRef(sig).split(parts, ' ', -1, false);
      std::set<StringRef> set(parts.begin(), parts.end());
      std::vector<std::string> plus, minus;
      for (StringRef p : parts)
        if (!baseSet.count(p))
          plus.push_back("+" + p.str());
      for (StringRef p : base)
        if (!set.count(p))
          minus.push_back("-" + p.str());
      os << formatv("  {0} layer{1} ({2}):", idx.size(),
                    idx.size() == 1 ? "" : "s", compactIndexes(idx));
      printNames(plus, 24, os);
      printNames(minus, 24, os);
      os << "\n";
    }
  }
  if (s.expertTensors)
    os << "mixture of experts: " << s.expertTensors << " expert tensors\n";
  std::vector<std::string> globals;
  for (const GgufTensor *t : s.globals.tensors)
    globals.push_back(t->name);
  os << "outside the layers:";
  printNames(globals, 24, os);
  os << "\n";
  os << "quantization mix:\n";
  for (auto &[name, count, bytes] : s.typeMix)
    os << formatv("  {0,-8} {1,6} tensors {2,12}\n", name, count,
                  humanBytes(bytes));
  // Per-layer quantization when it varies.
  std::map<std::string, std::vector<int>> byMix;
  for (const GgufLayer &l : s.layers) {
    if (!l.stack.empty())
      continue; // the main stack only
    std::map<std::string, unsigned> m;
    for (const GgufTensor *t : l.tensors) {
      const GgmlTypeInfo *ti = ggmlType(t->type);
      ++m[ti ? ti->name : formatv("?{0}", t->type).str()];
    }
    std::string key;
    for (auto &[n, c] : m)
      key += formatv("{0}{1}x{2}", key.empty() ? "" : " ", c, n).str();
    byMix[key].push_back(l.index);
  }
  if (byMix.size() > 1) {
    os << "per-layer mix:\n";
    for (auto &[mix, idx] : byMix)
      os << "  " << mix << ": blk " << compactIndexes(idx) << "\n";
  }
}

void printGgufTokenizer(const GgufFile &g, raw_ostream &os) {
  GgufTokenizer t = ggufTokenizer(g);
  os << "model: " << (t.model.empty() ? "?" : t.model);
  if (!t.pre.empty())
    os << ", pre-tokenizer: " << t.pre;
  os << "\ntokens: " << t.tokens << ", merges: " << t.merges << "\n";
  for (auto &[role, id, text] : t.special)
    os << formatv("  {0,-10} {1,7} {2}\n", role, id, pyStrRepr(text, 60));
  os << "added tokens (control, user defined): " << t.added.size() << "\n";
  for (size_t k = 0; k < t.added.size() && k < 64; ++k) {
    auto &[id, type, text] = t.added[k];
    os << formatv("  {0,7} {1,-12} {2}\n", id,
                  type == 3 ? "control" : "user", pyStrRepr(text, 80));
  }
  if (t.added.size() > 64)
    os << "  ...\n";
  os << "suspicious tokens: " << t.suspicious.size() << "\n";
  for (auto &[id, text, why] : t.suspicious)
    os << formatv("  {0,7} {1}: {2}\n", id, pyStrRepr(text, 80), why);
}

} // namespace kraftwerk::ml
