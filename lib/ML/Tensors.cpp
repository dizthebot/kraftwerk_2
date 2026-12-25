#include "kraftwerk/Support/CompilerBuiltins.h"
//===- Tensors.cpp - Tensors of a model file and their statistics ---------===//

#include "kraftwerk/ML/Tensors.h"
#include "kraftwerk/ML/ModelFile.h"

#include "llvm/Support/Format.h"
#include "llvm/Support/FormatVariadic.h"

#include <cmath>
#include <cstring>
#include <limits>

using namespace llvm;

namespace kraftwerk::ml {

const char *torchStorageDtype(StringRef storage) {
  static const std::pair<const char *, const char *> map[] = {
      {"FloatStorage", "F32"},  {"DoubleStorage", "F64"},
      {"HalfStorage", "F16"},   {"BFloat16Storage", "BF16"},
      {"LongStorage", "I64"},   {"IntStorage", "I32"},
      {"ShortStorage", "I16"},  {"CharStorage", "I8"},
      {"ByteStorage", "U8"},    {"BoolStorage", "BOOL"},
      {"ComplexFloatStorage", "C64"},
      {"Float8_e4m3fnStorage", "F8_E4M3"},
      {"Float8_e5m2Storage", "F8_E5M2"},
      {"UInt16Storage", "U16"}, {"UInt32Storage", "U32"},
      {"UInt64Storage", "U64"},
  };
  storage.consume_front("torch.");
  for (auto &[s, d] : map)
    if (storage == s)
      return d;
  return "";
}

unsigned dtypeBits(StringRef d) {
  static const std::pair<const char *, unsigned> map[] = {
      {"F64", 64}, {"F32", 32},    {"F16", 16},     {"BF16", 16},
      {"I64", 64}, {"I32", 32},    {"I16", 16},     {"I8", 8},
      {"U64", 64}, {"U32", 32},    {"U16", 16},     {"U8", 8},
      {"BOOL", 8}, {"C64", 64},    {"F8_E4M3", 8},  {"F8_E5M2", 8}};
  for (auto &[n, b] : map)
    if (d == n)
      return b;
  return 0;
}

std::vector<TensorInfo> modelTensors(const ModelFile &m) {
  if (!m.gguf)
    return m.tensors;
  std::vector<TensorInfo> out;
  for (const GgufTensor &g : m.gguf->tensors) {
    TensorInfo t;
    t.name = g.name;
    const GgmlTypeInfo *ti = ggmlType(g.type);
    t.dtype = ti ? ti->name : formatv("type {0}", g.type).str();
    // ggml's order (fastest first), as the other GGUF views show it.
    t.shape = g.dims;
    t.elements = g.elements;
    t.offset = g.fileOffset;
    t.bytes = g.bytes;
    t.readable = g.sizeKnown && g.fileOffset &&
                 g.fileOffset + g.bytes <= m.gguf->fileSize;
    t.bigEndian = m.gguf->bigEndian;
    t.infoOffset = g.infoOffset;
    out.push_back(std::move(t));
  }
  return out;
}

namespace {

float halfToFloat(uint16_t h) {
  uint32_t sign = uint32_t(h & 0x8000) << 16, exp = (h >> 10) & 0x1f,
           man = h & 0x3ff, bits;
  if (exp == 0) {
    if (man == 0) {
      bits = sign;
    } else { // subnormal
      int e = -1;
      do {
        ++e;
        man <<= 1;
      } while (!(man & 0x400));
      bits = sign | uint32_t(127 - 15 - e) << 23 | (man & 0x3ff) << 13;
    }
  } else if (exp == 31) {
    bits = sign | 0x7f800000 | man << 13;
  } else {
    bits = sign | (exp + 127 - 15) << 23 | man << 13;
  }
  float f;
  memcpy(&f, &bits, 4);
  return f;
}

float bf16ToFloat(uint16_t h) {
  uint32_t bits = uint32_t(h) << 16;
  float f;
  memcpy(&f, &bits, 4);
  return f;
}

float fp8ToFloat(uint8_t b, bool e5m2) {
  if (e5m2)
    return halfToFloat(uint16_t(b) << 8);
  // E4M3FN: no infinities, 0x7f/0xff is NaN, bias 7.
  uint32_t sign = b >> 7, exp = (b >> 3) & 0xf, man = b & 7;
  if (exp == 15 && man == 7)
    return std::numeric_limits<float>::quiet_NaN();
  float v = exp == 0 ? std::ldexp(float(man) / 8, -6)
                     : std::ldexp(1 + float(man) / 8, int(exp) - 7);
  return sign ? -v : v;
}

struct Acc {
  TensorStats s;
  double m = 0, m2 = 0; // Welford
  bool first = true;
  void add(double v) {
    ++s.count;
    if (std::isnan(v)) {
      ++s.nan;
      return;
    }
    if (std::isinf(v)) {
      ++s.inf;
      return;
    }
    if (v == 0)
      ++s.zeros;
    if (first) {
      s.min = s.max = v;
      first = false;
    } else {
      s.min = std::min(s.min, v);
      s.max = std::max(s.max, v);
    }
    uint64_t n = s.count - s.nan - s.inf;
    double d = v - m;
    m += d / double(n);
    m2 += d * (v - m);
  }
  TensorStats done() {
    uint64_t n = s.count - s.nan - s.inf;
    s.mean = m;
    s.stddev = n > 1 ? std::sqrt(m2 / double(n)) : 0;
    s.ok = true;
    return s;
  }
};

} // namespace

TensorStats tensorStats(ArrayRef<uint8_t> file, const TensorInfo &t) {
  TensorStats bad;
  if (!t.readable) {
    StringRef w = t.where;
    bad.error = w.ends_with("(strided)")
                    ? "a strided view of its storage (statistics read "
                      "contiguous tensors)"
                : w.ends_with("(compressed)")
                    ? "its storage is compressed in the zip"
                    : "data not stored plainly in the file";
    return bad;
  }
  if (t.offset + t.bytes > file.size() || t.offset + t.bytes < t.offset) {
    bad.error = "data runs past the end of the file";
    return bad;
  }
  const uint8_t *p = file.data() + t.offset;
  const bool swap = t.bigEndian;
  auto u16 = [&](uint64_t i) {
    uint16_t v;
    memcpy(&v, p + i, 2);
    return swap ? uint16_t(v << 8 | v >> 8) : v;
  };
  auto u32 = [&](uint64_t i) {
    uint32_t v;
    memcpy(&v, p + i, 4);
    return swap ? __builtin_bswap32(v) : v;
  };
  auto u64 = [&](uint64_t i) {
    uint64_t v;
    memcpy(&v, p + i, 8);
    return swap ? __builtin_bswap64(v) : v;
  };
  Acc a;
  StringRef d = t.dtype;
  if (d == "Q8_0") {
    // Blocks of 32: an f16 scale, then 32 int8.
    uint64_t blocks = t.elements / 32;
    if (blocks * 34 > t.bytes) {
      bad.error = "Q8_0 data shorter than its elements";
      return bad;
    }
    for (uint64_t b = 0; b < blocks; ++b) {
      float scale = halfToFloat(u16(b * 34));
      for (unsigned k = 0; k < 32; ++k)
        a.add(double(scale) * int8_t(p[b * 34 + 2 + k]));
    }
    return a.done();
  }
  unsigned bits = dtypeBits(d);
  if (!bits || d == "C64") {
    bad.error = "no statistics for " + d.str();
    return bad;
  }
  uint64_t es = bits / 8, n = t.elements;
  if (n * es > t.bytes) {
    bad.error = "data shorter than its elements";
    return bad;
  }
  for (uint64_t i = 0; i < n; ++i) {
    uint64_t o = i * es;
    double v;
    if (d == "F32") {
      uint32_t b = u32(o);
      float f;
      memcpy(&f, &b, 4);
      v = f;
    } else if (d == "F64") {
      uint64_t b = u64(o);
      memcpy(&v, &b, 8);
    } else if (d == "F16") {
      v = halfToFloat(u16(o));
    } else if (d == "BF16") {
      v = bf16ToFloat(u16(o));
    } else if (d == "F8_E4M3" || d == "F8_E5M2") {
      v = fp8ToFloat(p[o], d == "F8_E5M2");
    } else if (d == "I8") {
      v = int8_t(p[o]);
    } else if (d == "U8" || d == "BOOL") {
      v = p[o];
    } else if (d == "I16") {
      v = int16_t(u16(o));
    } else if (d == "U16") {
      v = u16(o);
    } else if (d == "I32") {
      v = int32_t(u32(o));
    } else if (d == "U32") {
      v = u32(o);
    } else if (d == "I64") {
      v = double(int64_t(u64(o)));
    } else {
      v = double(u64(o));
    }
    a.add(v);
  }
  return a.done();
}

void printTensors(ArrayRef<uint8_t> file, const std::vector<TensorInfo> &ts,
                  bool stats, raw_ostream &os) {
  uint64_t total = 0, params = 0;
  for (const TensorInfo &t : ts) {
    total += t.bytes;
    params += t.elements;
  }
  os << "tensors: " << ts.size() << ", " << params << " elements, " << total
     << " bytes\n";
  for (const TensorInfo &t : ts) {
    std::string shape;
    for (size_t k = 0; k < t.shape.size(); ++k)
      shape += (k ? ", " : "") + std::to_string(t.shape[k]);
    os << formatv("  {0,-40} {1,-6} [{2}]", t.name, t.dtype, shape);
    if (t.readable)
      os << formatv(" at 0x{0:x-} ({1} bytes)", t.offset, t.bytes);
    if (!t.where.empty())
      os << "  " << t.where;
    os << "\n";
    if (!stats)
      continue;
    TensorStats s = tensorStats(file, t);
    if (!s.ok) {
      os << "      no statistics: " << s.error << "\n";
      continue;
    }
    os << format("      min %.6g max %.6g mean %.6g std %.6g", s.min, s.max,
                 s.mean, s.stddev);
    if (s.zeros)
      os << formatv(" zeros {0} ({1:f1}%)", s.zeros,
                    100.0 * double(s.zeros) / double(s.count));
    if (s.nan)
      os << " NaN " << s.nan;
    if (s.inf)
      os << " Inf " << s.inf;
    os << "\n";
  }
}

} // namespace kraftwerk::ml
