//===- Onnx.cpp - ONNX models: graph, initializers, checks ----------------===//

#include "kraftwerk/ML/Onnx.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/FormatVariadic.h"

#include <algorithm>
#include <cstring>
#include <functional>
#include <map>
#include <set>

using namespace llvm;

namespace kraftwerk::ml::onnx {

namespace {

//===----------------------------------------------------------------------===//
// Protobuf wire format
//===----------------------------------------------------------------------===//

/// A length-delimited region of the file being decoded.
struct Reader {
  ArrayRef<uint8_t> d;
  uint64_t pos, end;
  bool bad = false;

  Reader(ArrayRef<uint8_t> d, uint64_t b, uint64_t e) : d(d), pos(b), end(e) {}
  bool atEnd() const { return bad || pos >= end; }

  uint64_t varint() {
    uint64_t v = 0;
    for (unsigned shift = 0; shift < 64; shift += 7) {
      if (pos >= end) {
        bad = true;
        return 0;
      }
      uint8_t b = d[pos++];
      v |= uint64_t(b & 0x7f) << shift;
      if (!(b & 0x80))
        return v;
    }
    bad = true;
    return 0;
  }
};

struct Field {
  uint32_t number = 0;
  unsigned wire = 0;
  uint64_t value = 0;           ///< Varint, fixed32/64.
  uint64_t begin = 0, size = 0; ///< Length-delimited payload.
};

/// The next field; false at the end or on malformed input (`r.bad`).
bool next(Reader &r, Field &f) {
  if (r.atEnd())
    return false;
  uint64_t key = r.varint();
  if (r.bad)
    return false;
  f.number = uint32_t(key >> 3);
  f.wire = key & 7;
  switch (f.wire) {
  case 0:
    f.value = r.varint();
    break;
  case 1:
    if (r.pos + 8 > r.end) {
      r.bad = true;
      return false;
    }
    f.value = 0;
    for (int k = 7; k >= 0; --k)
      f.value = f.value << 8 | r.d[r.pos + k];
    r.pos += 8;
    break;
  case 2: {
    uint64_t n = r.varint();
    if (r.bad || n > r.end - r.pos) {
      r.bad = true;
      return false;
    }
    f.begin = r.pos;
    f.size = n;
    r.pos += n;
    break;
  }
  case 5:
    if (r.pos + 4 > r.end) {
      r.bad = true;
      return false;
    }
    f.value = uint64_t(r.d[r.pos]) | uint64_t(r.d[r.pos + 1]) << 8 |
              uint64_t(r.d[r.pos + 2]) << 16 | uint64_t(r.d[r.pos + 3]) << 24;
    r.pos += 4;
    break;
  default: // groups (3, 4) are not used by ONNX
    r.bad = true;
    return false;
  }
  if (f.number == 0)
    r.bad = true;
  return !r.bad;
}

std::string str(ArrayRef<uint8_t> d, const Field &f) {
  return std::string(reinterpret_cast<const char *>(d.data() + f.begin),
                     f.size);
}

/// Repeated varints, packed or not.
void varints(ArrayRef<uint8_t> d, const Field &f, std::vector<int64_t> &out) {
  if (f.wire == 0) {
    out.push_back(int64_t(f.value));
    return;
  }
  if (f.wire != 2)
    return;
  Reader r(d, f.begin, f.begin + f.size);
  while (!r.atEnd())
    out.push_back(int64_t(r.varint()));
}

//===----------------------------------------------------------------------===//
// ModelProto
//===----------------------------------------------------------------------===//

const char *kDataTypes[] = {
    "UNDEFINED", "F32",     "U8",       "I8",      "U16",      "I16",
    "I32",       "I64",     "STRING",   "BOOL",    "F16",      "F64",
    "U32",       "U64",     "C64",      "C128",    "BF16",     "F8_E4M3",
    "F8_E4M3FNUZ", "F8_E5M2", "F8_E5M2FNUZ", "U4", "I4", "F4_E2M1"};

std::string gText(double v) {
  char buf[32];
  snprintf(buf, sizeof buf, "%g", v);
  return buf;
}

std::string shapeText(const std::vector<int64_t> &dims) {
  std::string s;
  for (size_t k = 0; k < dims.size(); ++k)
    s += (k ? ", " : "") + std::to_string(dims[k]);
  return "[" + s + "]";
}

std::string quoteName(StringRef s) {
  std::string out = "'";
  for (char c : s.take_front(120)) {
    if (c == '\'' || c == '\\')
      out += '\\';
    if (uint8_t(c) < 0x20)
      out += formatv("\\x{0:x-2}", unsigned(uint8_t(c))).str();
    else
      out += c;
  }
  return out + (s.size() > 120 ? "...'" : "'");
}

class Parser {
public:
  Parser(ArrayRef<uint8_t> d, Model &m) : d(d), m(m) {}
  void run();

private:
  ArrayRef<uint8_t> d;
  Model &m;
  unsigned depth = 0;

  void finding(uint64_t off, Severity s, std::string msg) {
    m.findings.push_back({off, s, std::move(msg)});
  }
  void malformed(const Reader &r, StringRef what) {
    finding(r.pos, Severity::Error,
            ("malformed protobuf in " + what + ": the runtime refuses the file")
                .str());
  }

  unsigned graph(uint64_t b, uint64_t e, unsigned parent, std::string owner);
  void node(uint64_t b, uint64_t e, Node &n);
  void attribute(uint64_t b, uint64_t e, Attribute &a, unsigned graphIndex,
                 const Node &n);
  void tensor(uint64_t b, uint64_t e, Initializer &t);
  void valueInfo(uint64_t b, uint64_t e, ValueInfo &v);
  std::string typeText(uint64_t b, uint64_t e);
  void function(uint64_t b, uint64_t e);
  std::pair<std::string, std::string> entry(uint64_t b, uint64_t e);

  void check();
  void checkGraph(unsigned g, const std::set<std::string> &outer);
  void checkExternal(const Initializer &t);
};

std::pair<std::string, std::string> Parser::entry(uint64_t b, uint64_t e) {
  std::pair<std::string, std::string> kv;
  Reader r(d, b, e);
  Field f;
  while (next(r, f))
    if (f.wire == 2 && f.number == 1)
      kv.first = str(d, f);
    else if (f.wire == 2 && f.number == 2)
      kv.second = str(d, f);
  if (r.bad)
    malformed(r, "a key/value entry");
  return kv;
}

std::string Parser::typeText(uint64_t b, uint64_t e) {
  Reader r(d, b, e);
  Field f;
  std::string out = "?";
  while (next(r, f)) {
    if (f.wire != 2)
      continue;
    if (f.number == 1 || f.number == 8) { // tensor_type, sparse_tensor_type
      Reader t(d, f.begin, f.begin + f.size);
      Field g;
      std::string elem = "?", dims;
      bool hasShape = false;
      while (next(t, g)) {
        if (g.number == 1 && g.wire == 0)
          elem = dataTypeName(int(g.value));
        else if (g.number == 2 && g.wire == 2) {
          hasShape = true;
          Reader s(d, g.begin, g.begin + g.size);
          Field dim;
          while (next(s, dim)) {
            if (dim.number != 1 || dim.wire != 2)
              continue;
            Reader x(d, dim.begin, dim.begin + dim.size);
            Field v;
            std::string one = "?";
            while (next(x, v))
              if (v.number == 1 && v.wire == 0)
                one = std::to_string(int64_t(v.value));
              else if (v.number == 2 && v.wire == 2)
                one = str(d, v);
            dims += (dims.empty() ? "" : ", ") + one;
          }
        }
      }
      out = elem + (hasShape ? "[" + dims + "]" : "");
      if (f.number == 8)
        out = "sparse " + out;
    } else if (f.number == 4) {
      out = "sequence";
    } else if (f.number == 5) {
      out = "map";
    } else if (f.number == 9) {
      out = "optional";
    }
  }
  return out;
}

void Parser::valueInfo(uint64_t b, uint64_t e, ValueInfo &v) {
  Reader r(d, b, e);
  Field f;
  while (next(r, f)) {
    if (f.number == 1 && f.wire == 2)
      v.name = str(d, f);
    else if (f.number == 2 && f.wire == 2)
      v.type = typeText(f.begin, f.begin + f.size);
  }
  if (r.bad)
    malformed(r, "a value info");
}

void Parser::tensor(uint64_t b, uint64_t e, Initializer &t) {
  t.offset = b;
  Reader r(d, b, e);
  Field f;
  while (next(r, f)) {
    switch (f.number) {
    case 1: {
      std::vector<int64_t> v;
      varints(d, f, v);
      t.dims.insert(t.dims.end(), v.begin(), v.end());
      break;
    }
    case 2:
      if (f.wire == 0)
        t.dataType = int(f.value);
      break;
    case 8:
      if (f.wire == 2)
        t.name = str(d, f);
      break;
    case 9:
      if (f.wire == 2) {
        t.rawOffset = f.begin;
        t.rawSize = f.size;
      }
      break;
    case 13:
      if (f.wire == 2) {
        auto [k, v] = entry(f.begin, f.begin + f.size);
        if (k == "location")
          t.location = v;
        else if (k == "offset")
          StringRef(v).getAsInteger(10, t.extOffset);
        else if (k == "length")
          StringRef(v).getAsInteger(10, t.extLength);
      }
      break;
    case 14:
      if (f.wire == 0)
        t.external = f.value == 1;
      break;
    case 4: case 5: case 7: case 10: case 11: {
      // Typed values: packed (wire 2) or one per field.
      if (f.wire == 2) {
        unsigned w = f.number == 4 ? 4 : f.number == 10 ? 8 : 0;
        if (w && !t.typedSize) {
          t.typedOffset = f.begin;
          t.typedSize = f.size;
        }
        if (w)
          t.typedValues += f.size / w;
        else {
          std::vector<int64_t> v;
          varints(d, f, v);
          t.typedValues += v.size();
        }
      } else {
        ++t.typedValues;
      }
      break;
    }
    case 6:
      ++t.typedValues;
      break;
    default:
      break;
    }
  }
  if (r.bad)
    malformed(r, "tensor " + quoteName(t.name));
}

void Parser::attribute(uint64_t b, uint64_t e, Attribute &a,
                       unsigned graphIndex, const Node &n) {
  Reader r(d, b, e);
  Field f;
  std::vector<std::string> parts;
  std::vector<std::pair<uint64_t, uint64_t>> subgraphs;
  std::string refAttr;
  while (next(r, f)) {
    switch (f.number) {
    case 1:
      if (f.wire == 2)
        a.name = str(d, f);
      break;
    case 20:
      if (f.wire == 0)
        a.type = int(f.value);
      break;
    case 21:
      if (f.wire == 2)
        refAttr = str(d, f);
      break;
    case 2: case 7: {
      if (f.wire == 5) {
        float v;
        uint32_t bits = uint32_t(f.value);
        memcpy(&v, &bits, 4);
        parts.push_back(gText(v));
      } else if (f.wire == 2) {
        for (uint64_t k = 0; k + 4 <= f.size && parts.size() < 16; k += 4) {
          float v;
          memcpy(&v, d.data() + f.begin + k, 4);
          parts.push_back(gText(v));
        }
        if (f.size / 4 > 16)
          parts.push_back(formatv("... {0} values", f.size / 4).str());
      }
      break;
    }
    case 3: case 8: {
      std::vector<int64_t> v;
      varints(d, f, v);
      for (int64_t x : v)
        if (parts.size() < 16)
          parts.push_back(std::to_string(x));
      break;
    }
    case 4: case 9:
      if (f.wire == 2 && parts.size() < 16)
        parts.push_back(quoteName(str(d, f)));
      break;
    case 5: case 10:
      if (f.wire == 2) {
        Initializer t;
        tensor(f.begin, f.begin + f.size, t);
        parts.push_back("tensor(" + std::string(dataTypeName(t.dataType)) +
                        shapeText(t.dims) + ")");
      }
      break;
    case 6: case 11:
      if (f.wire == 2)
        subgraphs.push_back({f.begin, f.begin + f.size});
      break;
    default:
      break;
    }
  }
  if (r.bad)
    malformed(r, "attribute " + quoteName(a.name));
  if (!refAttr.empty())
    parts.push_back("@" + refAttr);
  bool list = a.type >= 6 && a.type <= 10;
  a.text = (list ? "[" : "") + join(parts, ", ") + (list ? "]" : "");
  for (auto [gb, ge] : subgraphs) {
    std::string owner = n.opType + (n.name.empty() ? "" : " " + quoteName(n.name)) +
                        " " + a.name;
    a.graphs.push_back(graph(gb, ge, graphIndex, owner));
  }
  if (!subgraphs.empty())
    a.text = formatv("<{0} graph{1}>", subgraphs.size(),
                     subgraphs.size() == 1 ? "" : "s")
                 .str();
}

void Parser::node(uint64_t b, uint64_t e, Node &n) {
  n.offset = b;
  Reader r(d, b, e);
  Field f;
  while (next(r, f)) {
    if (f.wire != 2)
      continue;
    switch (f.number) {
    case 1: n.inputs.push_back(str(d, f)); break;
    case 2: n.outputs.push_back(str(d, f)); break;
    case 3: n.name = str(d, f); break;
    case 4: n.opType = str(d, f); break;
    case 7: n.domain = str(d, f); break;
    default: break;
    }
  }
  if (r.bad)
    malformed(r, "node " + quoteName(n.name));
  // Attributes are read by the caller: subgraphs append to Model::graphs.
}

unsigned Parser::graph(uint64_t b, uint64_t e, unsigned parent,
                       std::string owner) {
  unsigned index = m.graphs.size();
  m.graphs.emplace_back();
  m.graphs[index].parent = parent;
  m.graphs[index].owner = std::move(owner);
  if (++depth > 64) {
    finding(b, Severity::Error, "subgraphs nested more than 64 deep");
    --depth;
    return index;
  }
  Reader r(d, b, e);
  Field f;
  std::vector<std::pair<uint64_t, uint64_t>> nodes;
  while (next(r, f)) {
    if (f.wire != 2)
      continue;
    switch (f.number) {
    case 1: nodes.push_back({f.begin, f.begin + f.size}); break;
    case 2: m.graphs[index].name = str(d, f); break;
    case 5: {
      Initializer t;
      tensor(f.begin, f.begin + f.size, t);
      m.graphs[index].initializers.push_back(std::move(t));
      break;
    }
    case 11: case 12: case 13: {
      ValueInfo v;
      valueInfo(f.begin, f.begin + f.size, v);
      auto &list = f.number == 11 ? m.graphs[index].inputs
                   : f.number == 12 ? m.graphs[index].outputs
                                    : m.graphs[index].valueInfo;
      list.push_back(std::move(v));
      break;
    }
    default:
      break;
    }
  }
  if (r.bad)
    malformed(r, "graph " + quoteName(m.graphs[index].name));
  for (auto [nb, ne] : nodes) {
    Node n;
    node(nb, ne, n);
    // The node's attributes (subgraphs append to m.graphs: no references
    // into it are held across this).
    Reader ar(d, nb, ne);
    Field af;
    while (next(ar, af))
      if (af.number == 5 && af.wire == 2) {
        Attribute a;
        attribute(af.begin, af.begin + af.size, a, index, n);
        n.attributes.push_back(std::move(a));
      }
    m.graphs[index].nodes.push_back(std::move(n));
  }
  --depth;
  return index;
}

void Parser::function(uint64_t b, uint64_t e) {
  Function fn;
  Reader r(d, b, e);
  Field f;
  uint64_t gb = b;
  while (next(r, f)) {
    if (f.wire != 2)
      continue;
    switch (f.number) {
    case 1: fn.name = str(d, f); break;
    case 10: fn.domain = str(d, f); break;
    case 4: fn.inputs.push_back(str(d, f)); break;
    case 5: fn.outputs.push_back(str(d, f)); break;
    default: break;
    }
  }
  if (r.bad)
    malformed(r, "function " + quoteName(fn.name));
  // Its nodes (field 7) as a graph of their own.
  fn.graph = m.graphs.size();
  m.graphs.emplace_back();
  m.graphs[fn.graph].owner = "function " + fn.domain + "." + fn.name;
  m.graphs[fn.graph].name = fn.name;
  Reader nr(d, gb, e);
  while (next(nr, f))
    if (f.number == 7 && f.wire == 2) {
      Node n;
      node(f.begin, f.begin + f.size, n);
      Reader ar(d, f.begin, f.begin + f.size);
      Field af;
      while (next(ar, af))
        if (af.number == 5 && af.wire == 2) {
          Attribute a;
          attribute(af.begin, af.begin + af.size, a, fn.graph, n);
          n.attributes.push_back(std::move(a));
        }
      m.graphs[fn.graph].nodes.push_back(std::move(n));
    }
  for (const std::string &in : fn.inputs)
    m.graphs[fn.graph].inputs.push_back({in, "?"});
  for (const std::string &out : fn.outputs)
    m.graphs[fn.graph].outputs.push_back({out, "?"});
  m.functions.push_back(std::move(fn));
}

void Parser::run() {
  Reader r(d, 0, d.size());
  Field f;
  bool sawGraph = false;
  std::vector<std::pair<uint64_t, uint64_t>> functions;
  while (next(r, f)) {
    switch (f.number) {
    case 1: if (f.wire == 0) m.irVersion = int64_t(f.value); break;
    case 2: if (f.wire == 2) m.producer = str(d, f); break;
    case 3: if (f.wire == 2) m.producerVersion = str(d, f); break;
    case 4: if (f.wire == 2) m.domain = str(d, f); break;
    case 5: if (f.wire == 0) m.modelVersion = int64_t(f.value); break;
    case 6: if (f.wire == 2) m.doc = str(d, f); break;
    case 7:
      if (f.wire == 2 && !sawGraph) {
        sawGraph = true;
        graph(f.begin, f.begin + f.size, ~0u, "");
      } else if (f.wire == 2) {
        finding(f.begin, Severity::Warning,
                "a second graph field: protobuf merges it into the first");
      }
      break;
    case 8:
      if (f.wire == 2) {
        Reader o(d, f.begin, f.begin + f.size);
        Field g;
        std::string domain;
        int64_t version = 0;
        while (next(o, g))
          if (g.number == 1 && g.wire == 2)
            domain = str(d, g);
          else if (g.number == 2 && g.wire == 0)
            version = int64_t(g.value);
        m.opsets.push_back({domain, version});
      }
      break;
    case 14:
      if (f.wire == 2)
        m.metadata.push_back(entry(f.begin, f.begin + f.size));
      break;
    case 25:
      if (f.wire == 2)
        functions.push_back({f.begin, f.begin + f.size});
      break;
    default:
      break;
    }
  }
  if (r.bad) {
    malformed(r, "the model");
    if (!sawGraph)
      return;
  }
  if (!sawGraph) {
    finding(0, Severity::Error, "no graph: not an ONNX model");
    return;
  }
  // A graph is at index 0 only if parsed first; functions after.
  for (auto [b, e] : functions)
    function(b, e);
  m.parsed = true;
  if (r.pos != d.size() && !r.bad)
    finding(r.pos, Severity::Warning, "bytes after the model");
  check();
}

//===----------------------------------------------------------------------===//
// Checks
//===----------------------------------------------------------------------===//

/// Operator domains onnxruntime (and the ONNX standard) implement.
bool knownDomain(StringRef dom) {
  static const char *names[] = {
      "",                       "ai.onnx",
      "ai.onnx.ml",             "ai.onnx.training",
      "ai.onnx.preview.training", "com.microsoft",
      "com.microsoft.nchwc",    "com.microsoft.experimental",
      "com.microsoft.dml",      "com.ms.internal.nhwc",
      "org.pytorch.aten",       "com.microsoft.mlfeaturizers"};
  for (const char *n : names)
    if (dom == n)
      return true;
  return false;
}

void Parser::checkExternal(const Initializer &t) {
  if (!t.external && t.location.empty())
    return;
  StringRef loc = t.location;
  std::string who = "tensor " + quoteName(t.name);
  if (loc.empty()) {
    finding(t.offset, Severity::Error,
            who + ": external data without a location");
    return;
  }
  bool absolute = loc.starts_with("/") || loc.starts_with("\\") ||
                  (loc.size() > 1 && loc[1] == ':') || loc.starts_with("~");
  bool parent = false;
  for (StringRef rest = loc; !rest.empty();) {
    size_t cut = rest.find_first_of("/\\");
    parent |= rest.take_front(cut) == "..";
    rest = cut == StringRef::npos ? StringRef() : rest.drop_front(cut + 1);
  }
  if (absolute || parent) {
    finding(t.offset, Severity::Error,
            who + ": external data location " + quoteName(loc) +
                (absolute ? " is an absolute path" : " leaves the model's directory ('..')") +
                ": loading the model reads that file into the tensor (path "
                "traversal; onnx.load and onnxruntime before their fixes "
                "follow it)");
    m.verdict = Verdict::Dangerous;
  } else {
    finding(t.offset, Severity::Info,
            who + ": data in the external file " + quoteName(loc) +
                formatv(" (offset {0}, length {1})", t.extOffset, t.extLength)
                    .str());
  }
}

void Parser::checkGraph(unsigned gi, const std::set<std::string> &outer) {
  const Graph &g = m.graphs[gi];
  std::set<std::string> defined = outer;
  std::set<std::string> later; // defined by any node of this graph
  for (const Node &n : g.nodes)
    for (const std::string &o : n.outputs)
      if (!o.empty())
        later.insert(o);
  for (const ValueInfo &v : g.inputs)
    defined.insert(v.name);
  for (const Initializer &t : g.initializers) {
    defined.insert(t.name);
    checkExternal(t);
    // Size of inline data against the shape.
    const char *dt = dataTypeName(t.dataType);
    unsigned bits = dtypeBits(dt);
    if (!strcmp(dt, "C128"))
      bits = 128;
    else if (!strcmp(dt, "U4") || !strcmp(dt, "I4") || !strcmp(dt, "F4_E2M1"))
      bits = 4;
    uint64_t numel = 1;
    bool overflow = false;
    for (int64_t x : t.dims) {
      if (x < 0) {
        finding(t.offset, Severity::Error,
                "tensor " + quoteName(t.name) + ": negative dimension");
        overflow = true;
        break;
      }
      if (x && numel > (uint64_t(1) << 62) / uint64_t(x))
        overflow = true;
      numel *= uint64_t(x);
    }
    if (overflow)
      continue;
    if (t.rawSize && bits && (numel * bits + 7) / 8 != t.rawSize)
      finding(t.offset, Severity::Error,
              formatv("tensor {0}: {1}{2} needs {3} bytes, raw_data holds {4}",
                      quoteName(t.name), dt, shapeText(t.dims),
                      (numel * bits + 7) / 8, t.rawSize)
                  .str());
    if (t.typedValues && !t.rawSize && t.typedValues != numel &&
        strcmp(dt, "F16") && strcmp(dt, "BF16"))
      finding(t.offset, Severity::Warning,
              formatv("tensor {0}: {1} elements by shape, {2} values given",
                      quoteName(t.name), numel, t.typedValues)
                  .str());
    if (t.external && t.extLength && bits &&
        (numel * bits + 7) / 8 != t.extLength)
      finding(t.offset, Severity::Error,
              formatv("tensor {0}: {1} bytes by shape, external data length "
                      "{2}",
                      quoteName(t.name), (numel * bits + 7) / 8, t.extLength)
                  .str());
  }
  std::set<std::string> seenOut;
  std::map<std::string, std::string> functions;
  for (const Function &f : m.functions)
    functions[f.domain + "." + f.name] = f.name;
  std::set<std::string> domains;
  for (auto &[dom, v] : m.opsets)
    domains.insert(dom == "ai.onnx" ? "" : dom);
  for (const Node &n : g.nodes) {
    std::string label = n.opType + (n.name.empty() ? "" : " " + quoteName(n.name));
    for (const std::string &in : n.inputs) {
      if (in.empty() || defined.count(in))
        continue;
      if (later.count(in))
        finding(n.offset, Severity::Warning,
                "node " + label + ": input " + quoteName(in) +
                    " is computed by a later node (ONNX requires the nodes in "
                    "topological order)");
      else
        finding(n.offset, Severity::Error,
                "node " + label + ": input " + quoteName(in) +
                    " is defined nowhere (no graph input, initializer or node "
                    "output)");
    }
    for (const std::string &o : n.outputs) {
      if (o.empty())
        continue;
      if (!seenOut.insert(o).second)
        finding(n.offset, Severity::Error,
                "node " + label + ": output " + quoteName(o) +
                    " is produced twice (ONNX graphs are single assignment)");
      defined.insert(o);
    }
    std::string dom = n.domain == "ai.onnx" ? "" : n.domain;
    bool isFunction = functions.count(n.domain + "." + n.opType);
    if (!isFunction && !knownDomain(n.domain)) {
      finding(n.offset, Severity::Warning,
              "node " + label + ": operator domain " + quoteName(n.domain) +
                  " is no standard or onnxruntime domain: a custom operator "
                  "the runtime implements only with a native library the "
                  "program registers (or the load fails)");
      m.verdict = std::max(m.verdict, Verdict::Unknown);
    }
    if (!isFunction && !domains.count(dom))
      finding(n.offset, Severity::Warning,
              "node " + label + ": domain " + quoteName(n.domain) +
                  " has no opset import");
    for (const Attribute &a : n.attributes)
      for (unsigned sub : a.graphs)
        checkGraph(sub, defined);
  }
  for (const ValueInfo &v : g.outputs)
    if (!defined.count(v.name) && gi == 0)
      finding(0, Severity::Error,
              "graph output " + quoteName(v.name) + " is never produced");
}

void Parser::check() {
  if (m.irVersion <= 0)
    finding(0, Severity::Warning, "no ir_version");
  if (m.opsets.empty())
    finding(0, Severity::Warning, "no opset_import");
  std::set<std::string> none;
  checkGraph(0, none);
  for (const Function &f : m.functions) {
    std::set<std::string> outer;
    checkGraph(f.graph, outer);
  }
  // Custom domains that onnxruntime-extensions maps to Python callbacks.
  for (const Graph &g : m.graphs)
    for (const Node &n : g.nodes)
      if (n.domain == "ai.onnx.contrib" &&
          StringRef(n.opType).starts_with("Py"))
        finding(n.offset, Severity::Warning,
                "node " + n.opType +
                    ": onnxruntime-extensions runs a Python function the "
                    "loading program registered under this name "
                    "(onnx_op): the model names it, the program supplies it");
}

} // namespace

const char *dataTypeName(int t) {
  if (t >= 0 && size_t(t) < std::size(kDataTypes))
    return kDataTypes[t];
  return "?";
}

bool looksLikeOnnx(ArrayRef<uint8_t> d) {
  // ir_version (field 1, varint) first, as every exporter writes it, then
  // the rest must decode as fields up to a graph.
  // Skipping a field reads only its length: the scan is cheap.
  if (d.size() < 16 || d[0] != 0x08 || d[1] == 0 || d[1] > 20)
    return false;
  Reader r(d, 0, d.size());
  Field f;
  for (unsigned fields = 0; fields < 64 && next(r, f); ++fields) {
    if (f.number == 7 && f.wire == 2)
      return true;
    if (f.number > 30)
      return false;
  }
  return false;
}

Model parse(ArrayRef<uint8_t> d) {
  Model m;
  Parser(d, m).run();
  for (const Finding &f : m.findings)
    if (f.severity == Severity::Error)
      m.verdict = std::max(m.verdict, Verdict::Unknown);
  std::stable_sort(m.findings.begin(), m.findings.end(),
                   [](const Finding &a, const Finding &b) {
                     return a.severity > b.severity;
                   });
  return m;
}

std::vector<TensorInfo> tensors(const Model &m) {
  std::vector<TensorInfo> out;
  for (const Graph &g : m.graphs)
    for (const Initializer &t : g.initializers) {
      TensorInfo ti;
      ti.name = t.name;
      ti.dtype = dataTypeName(t.dataType);
      ti.shape = t.dims;
      ti.elements = 1;
      for (int64_t x : t.dims)
        ti.elements = x >= 0 ? ti.elements * uint64_t(x) : 0;
      ti.infoOffset = t.offset;
      if (t.rawSize) {
        ti.offset = t.rawOffset;
        ti.bytes = t.rawSize;
        unsigned bits = dtypeBits(ti.dtype);
        ti.readable = bits && (ti.elements * bits + 7) / 8 == t.rawSize;
      } else if (t.external || !t.location.empty()) {
        ti.bytes = t.extLength;
        ti.where = "external " + t.location;
      } else if (t.typedSize &&
                 ((ti.dtype == "F32" && t.typedSize == ti.elements * 4) ||
                  (ti.dtype == "F64" && t.typedSize == ti.elements * 8))) {
        // Packed float_data / double_data: the values as stored.
        ti.offset = t.typedOffset;
        ti.bytes = t.typedSize;
        ti.readable = true;
        ti.where = ti.dtype == "F32" ? "float_data" : "double_data";
      } else if (t.typedValues) {
        ti.where = "typed fields";
      }
      out.push_back(std::move(ti));
    }
  return out;
}

void printSummary(const Model &m, raw_ostream &os) {
  os << "ir_version: " << m.irVersion << "\n";
  if (!m.producer.empty())
    os << "producer: " << m.producer << " " << m.producerVersion << "\n";
  std::string ops;
  for (auto &[dom, v] : m.opsets)
    ops += formatv("{0}{1} {2}", ops.empty() ? "" : ", ",
                   dom.empty() ? "ai.onnx" : dom, v)
               .str();
  os << "opsets: " << (ops.empty() ? "none" : ops) << "\n";
  for (auto &[k, v] : m.metadata)
    os << "metadata " << k << ": " << quoteName(v) << "\n";
  if (m.graphs.empty())
    return;
  const Graph &g = m.graphs[0];
  unsigned nodes = 0, inits = 0;
  std::map<std::string, unsigned> hist;
  for (const Graph &x : m.graphs) {
    nodes += x.nodes.size();
    inits += x.initializers.size();
    for (const Node &n : x.nodes)
      ++hist[(n.domain.empty() || n.domain == "ai.onnx" ? "" : n.domain + ".") +
             n.opType];
  }
  os << "graph: " << quoteName(g.name) << ", " << g.inputs.size()
     << " inputs, " << g.outputs.size() << " outputs, " << nodes << " nodes, "
     << inits << " initializers, " << m.graphs.size() - 1 - m.functions.size()
     << " subgraphs, " << m.functions.size() << " functions\n";
  for (const ValueInfo &v : g.inputs)
    os << "  input  " << v.name << ": " << v.type << "\n";
  for (const ValueInfo &v : g.outputs)
    os << "  output " << v.name << ": " << v.type << "\n";
  std::vector<std::pair<unsigned, std::string>> byCount;
  for (auto &[k, v] : hist)
    byCount.push_back({v, k});
  std::sort(byCount.begin(), byCount.end(),
            [](auto &a, auto &b) { return a.first > b.first; });
  std::string line;
  for (auto &[c, k] : byCount)
    line += formatv("{0}{1} x{2}", line.empty() ? "" : ", ", k, c).str();
  os << "operators: " << line << "\n";
}

void printGraph(const Model &m, raw_ostream &os) {
  std::function<void(unsigned, unsigned)> print = [&](unsigned gi,
                                                      unsigned indent) {
    const Graph &g = m.graphs[gi];
    std::string pad(indent, ' ');
    for (const ValueInfo &v : g.inputs)
      os << pad << "input %" << v.name << ": " << v.type << "\n";
    for (const Initializer &t : g.initializers)
      os << pad << "init %" << t.name << ": " << dataTypeName(t.dataType)
         << shapeText(t.dims)
         << (t.external || !t.location.empty()
                 ? " external " + quoteName(t.location)
                 : "")
         << "\n";
    for (const Node &n : g.nodes) {
      os << pad;
      for (size_t k = 0; k < n.outputs.size(); ++k)
        os << (k ? ", " : "") << "%" << n.outputs[k];
      os << " = " << (n.domain.empty() ? "" : n.domain + ".") << n.opType;
      if (!n.name.empty())
        os << " " << quoteName(n.name);
      os << "(";
      for (size_t k = 0; k < n.inputs.size(); ++k)
        os << (k ? ", " : "") << (n.inputs[k].empty() ? "" : "%" + n.inputs[k]);
      os << ")";
      bool first = true;
      for (const Attribute &a : n.attributes) {
        if (!a.graphs.empty())
          continue;
        os << (first ? " {" : ", ") << a.name << "=" << a.text;
        first = false;
      }
      if (!first)
        os << "}";
      os << "  @0x" << utohexstr(n.offset, true) << "\n";
      for (const Attribute &a : n.attributes)
        for (unsigned sub : a.graphs) {
          os << pad << "  " << a.name << ": graph "
             << quoteName(m.graphs[sub].name) << " {\n";
          print(sub, indent + 4);
          os << pad << "  }\n";
        }
    }
    for (const ValueInfo &v : g.outputs)
      os << pad << "return %" << v.name << ": " << v.type << "\n";
  };
  if (m.graphs.empty())
    return;
  print(0, 0);
  for (const Function &f : m.functions) {
    os << "\nfunction " << f.domain << "." << f.name << "(";
    for (size_t k = 0; k < f.inputs.size(); ++k)
      os << (k ? ", " : "") << "%" << f.inputs[k];
    os << ") {\n";
    print(f.graph, 4);
    os << "}\n";
  }
}

} // namespace kraftwerk::ml::onnx
