//===- ModelFile.cpp - Containers ML models ship in -----------------------===//

#include "kraftwerk/ML/ModelFile.h"

#include "llvm/ADT/DenseSet.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/Support/Format.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"

#include <zlib.h>

#include <algorithm>
#include <functional>
#include <map>
#include <set>

using namespace llvm;

namespace kraftwerk::ml {

namespace {

using K = Value::Kind;

uint16_t rd16(ArrayRef<uint8_t> d, uint64_t o) {
  return uint16_t(d[o] | (d[o + 1] << 8));
}
uint32_t rd32(ArrayRef<uint8_t> d, uint64_t o) {
  return uint32_t(d[o]) | (uint32_t(d[o + 1]) << 8) |
         (uint32_t(d[o + 2]) << 16) | (uint32_t(d[o + 3]) << 24);
}
uint64_t rd64(ArrayRef<uint8_t> d, uint64_t o) {
  return uint64_t(rd32(d, o)) | (uint64_t(rd32(d, o + 4)) << 32);
}

std::string hexOff(uint64_t o) { return formatv("0x{0:x-}", o).str(); }

const Value &eff(const Value &v) {
  return v.kind == K::Call && v.folded ? *v.folded : v;
}

/// Inflates zlib (windowBits 15), gzip (31) or raw deflate (-15) data, up
/// to `limit` bytes.
bool inflateData(ArrayRef<uint8_t> in, int windowBits, uint64_t limit,
                 std::vector<uint8_t> &out, std::string &err) {
  z_stream zs{};
  if (inflateInit2(&zs, windowBits) != Z_OK) {
    err = "inflateInit failed";
    return false;
  }
  zs.next_in = const_cast<Bytef *>(in.data());
  uint64_t inLeft = in.size();
  uint8_t buf[1 << 16];
  int rc = Z_OK;
  while (rc != Z_STREAM_END) {
    if (zs.avail_in == 0 && inLeft) {
      zs.avail_in = uInt(std::min<uint64_t>(inLeft, 1u << 30));
      inLeft -= zs.avail_in;
    }
    zs.next_out = buf;
    zs.avail_out = sizeof buf;
    rc = inflate(&zs, Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END) {
      err = zs.msg ? zs.msg : "inflate failed";
      inflateEnd(&zs);
      return false;
    }
    out.insert(out.end(), buf, buf + (sizeof buf - zs.avail_out));
    if (out.size() > limit) {
      err = formatv("more than {0} bytes when decompressed", limit).str();
      inflateEnd(&zs);
      return false;
    }
    if (rc == Z_OK && zs.avail_in == 0 && !inLeft &&
        zs.avail_out == sizeof buf) {
      err = "compressed data ends early";
      inflateEnd(&zs);
      return false;
    }
  }
  inflateEnd(&zs);
  return true;
}

constexpr uint64_t kInflateLimit = 1ull << 30;

//===----------------------------------------------------------------------===//
// Zip (with zip64), keeping the layout for checks
//===----------------------------------------------------------------------===//

struct ZipEntry {
  ContainerEntry e;
  uint16_t flags = 0;
  bool localOk = false;
};

struct Zip {
  std::vector<ZipEntry> entries;
  uint64_t cdOffset = 0, cdSize = 0, eocd = 0;
};

bool parseZip(ArrayRef<uint8_t> d, Zip &z, std::vector<Finding> &f) {
  const uint64_t n = d.size();
  if (n < 22)
    return false;
  uint64_t lo = n > 22 + 65535 ? n - 22 - 65535 : 0;
  uint64_t eocd = UINT64_MAX;
  for (uint64_t o = n - 22 + 1; o-- > lo;)
    if (rd32(d, o) == 0x06054b50) {
      eocd = o;
      break;
    }
  if (eocd == UINT64_MAX)
    return false;
  z.eocd = eocd;
  uint64_t count = rd16(d, eocd + 10);
  z.cdSize = rd32(d, eocd + 12);
  z.cdOffset = rd32(d, eocd + 16);
  if (count == 0xFFFF || z.cdSize == 0xFFFFFFFF || z.cdOffset == 0xFFFFFFFF) {
    // Zip64 end of central directory locator, right before the EOCD.
    if (eocd >= 20 && rd32(d, eocd - 20) == 0x07064b50) {
      uint64_t rec = rd64(d, eocd - 12);
      if (rec + 56 <= n && rd32(d, rec) == 0x06064b50) {
        count = rd64(d, rec + 32);
        z.cdSize = rd64(d, rec + 40);
        z.cdOffset = rd64(d, rec + 48);
      } else {
        f.push_back({eocd, Severity::Error, "zip64 record missing"});
        return false;
      }
    }
  }
  if (z.cdOffset > n || z.cdSize > n - z.cdOffset) {
    f.push_back({eocd, Severity::Error,
                 "central directory lies outside the file"});
    return false;
  }
  uint64_t o = z.cdOffset, end = z.cdOffset + z.cdSize;
  for (uint64_t k = 0; k < count; ++k) {
    if (o + 46 > end || rd32(d, o) != 0x02014b50) {
      f.push_back({o, Severity::Error,
                   formatv("central directory holds {0} of {1} entries", k,
                           count)
                       .str()});
      break;
    }
    ZipEntry ze;
    ze.flags = rd16(d, o + 8);
    ze.e.method = rd16(d, o + 10);
    ze.e.compressedSize = rd32(d, o + 20);
    ze.e.size = rd32(d, o + 24);
    uint16_t nameLen = rd16(d, o + 28), extraLen = rd16(d, o + 30),
             commentLen = rd16(d, o + 32);
    ze.e.offset = rd32(d, o + 42);
    if (o + 46 + nameLen + extraLen + commentLen > end) {
      f.push_back({o, Severity::Error, "central directory entry truncated"});
      break;
    }
    ze.e.name.assign(reinterpret_cast<const char *>(d.data() + o + 46),
                     nameLen);
    // Zip64 extra field.
    uint64_t x = o + 46 + nameLen, xe = x + extraLen;
    while (x + 4 <= xe) {
      uint16_t id = rd16(d, x), len = rd16(d, x + 2);
      if (x + 4 + len > xe)
        break;
      if (id == 1) {
        uint64_t q = x + 4, qe = q + len;
        if (ze.e.size == 0xFFFFFFFF && q + 8 <= qe)
          ze.e.size = rd64(d, q), q += 8;
        if (ze.e.compressedSize == 0xFFFFFFFF && q + 8 <= qe)
          ze.e.compressedSize = rd64(d, q), q += 8;
        if (ze.e.offset == 0xFFFFFFFF && q + 8 <= qe)
          ze.e.offset = rd64(d, q), q += 8;
      }
      x += 4 + len;
    }
    // Local header.
    uint64_t L = ze.e.offset;
    if (L + 30 <= n && rd32(d, L) == 0x04034b50) {
      uint16_t ln = rd16(d, L + 26), le = rd16(d, L + 28);
      ze.e.dataOffset = L + 30 + ln + le;
      ze.localOk = true;
      if (L + 30 + ln <= n) {
        StringRef localName(reinterpret_cast<const char *>(d.data() + L + 30),
                            ln);
        if (localName != ze.e.name)
          f.push_back({L, Severity::Warning,
                       formatv("local header names {0}, the central directory "
                               "{1}: readers disagree on the name",
                               pyStrRepr(localName, 80),
                               pyStrRepr(ze.e.name, 80))
                           .str()});
      }
      if (rd16(d, L + 8) != ze.e.method)
        f.push_back({L, Severity::Warning,
                     "local header and central directory disagree on the "
                     "compression method of " +
                         ze.e.name});
      if (ze.e.dataOffset > n || ze.e.compressedSize > n - ze.e.dataOffset) {
        f.push_back({L, Severity::Error,
                     ze.e.name + ": data runs past the end of the file"});
        ze.localOk = false;
      }
    } else {
      f.push_back({L, Severity::Error,
                   ze.e.name + ": no local header at " + hexOff(L)});
    }
    if (ze.flags & 1)
      f.push_back({L, Severity::Warning, ze.e.name + ": encrypted entry"});
    z.entries.push_back(std::move(ze));
    o += 46 + nameLen + extraLen + commentLen;
  }
  return true;
}

/// An entry's bytes: a slice of the file when stored, else inflated into
/// `storage`.
bool entryData(ArrayRef<uint8_t> d, const ZipEntry &ze,
               std::vector<uint8_t> &storage, ArrayRef<uint8_t> &out,
               std::string &err) {
  if (!ze.localOk) {
    err = "unreadable entry";
    return false;
  }
  ArrayRef<uint8_t> raw = d.slice(ze.e.dataOffset, ze.e.compressedSize);
  if (ze.e.method == 0) {
    out = raw;
    return true;
  }
  if (ze.e.method != 8) {
    err = formatv("compression method {0} not supported", ze.e.method).str();
    return false;
  }
  if (!inflateData(raw, -15, kInflateLimit, storage, err))
    return false;
  out = storage;
  return true;
}

//===----------------------------------------------------------------------===//
// Helpers over evaluations
//===----------------------------------------------------------------------===//

void forEachValue(const Evaluation &e, function_ref<void(const Value &)> fn) {
  DenseSet<const Value *> seen;
  std::vector<const Value *> work;
  auto add = [&](const ValueRef &v) {
    if (v && seen.insert(v.get()).second)
      work.push_back(v.get());
  };
  add(e.result);
  for (const ValueRef &c : e.calls)
    add(c);
  for (const auto &[k, v] : e.memo)
    add(v);
  while (!work.empty()) {
    const Value *v = work.back();
    work.pop_back();
    fn(*v);
    for (const ValueRef &c : v->items)
      add(c);
    add(v->callee);
    add(v->args);
    add(v->kwargs);
    add(v->folded);
    add(v->pid);
    for (const ValueRef &c : v->buildStates)
      add(c);
    for (const ValueRef &c : v->appended)
      add(c);
    for (const auto &[k, x] : v->setItems) {
      add(k);
      add(x);
    }
  }
}

unsigned torchElementSize(StringRef type) {
  static const std::pair<const char *, unsigned> map[] = {
      {"FloatStorage", 4},  {"DoubleStorage", 8},  {"HalfStorage", 2},
      {"BFloat16Storage", 2}, {"LongStorage", 8},  {"IntStorage", 4},
      {"ShortStorage", 2},  {"CharStorage", 1},    {"ByteStorage", 1},
      {"BoolStorage", 1},   {"ComplexFloatStorage", 8},
      {"ComplexDoubleStorage", 16}, {"QInt8Storage", 1},
      {"QUInt8Storage", 1}, {"QInt32Storage", 4}, {"UntypedStorage", 1},
  };
  for (auto &[t, s] : map)
    if (type == t)
      return s;
  return 0;
}

/// The torch storages a pickle references: ('storage', type, key,
/// location, numel, ...).
std::vector<StorageRef> collectStorages(const Evaluation &e) {
  std::vector<StorageRef> out;
  std::set<std::string> seen;
  forEachValue(e, [&](const Value &v) {
    if (v.kind != K::PersistentRef || !v.pid)
      return;
    const Value &pid = eff(*v.pid);
    if (pid.kind != K::Tuple || pid.items.size() < 5)
      return;
    const Value &tag = eff(*pid.items[0]), &type = eff(*pid.items[1]),
                &key = eff(*pid.items[2]), &loc = eff(*pid.items[3]),
                &numel = eff(*pid.items[4]);
    if (tag.kind != K::Str || tag.s != "storage" || key.kind != K::Str)
      return;
    if (!seen.insert(key.s).second)
      return;
    StorageRef s;
    s.key = key.s;
    s.type = type.kind == K::Global ? type.name : "?";
    s.location = loc.kind == K::Str ? loc.s : "?";
    s.numel = numel.kind == K::Int && numel.i > 0 ? uint64_t(numel.i) : 0;
    out.push_back(std::move(s));
  });
  std::sort(out.begin(), out.end(), [](const StorageRef &a, const StorageRef &b) {
    if (a.key.size() != b.key.size() && isDigit(a.key[0]) && isDigit(b.key[0]))
      return a.key.size() < b.key.size();
    return a.key < b.key;
  });
  return out;
}

/// A dict-like value's entry by string key (Dict items or setItems).
const Value *lookup(const Value &d0, StringRef key) {
  const Value &d = eff(d0);
  if (d.kind == K::Dict)
    for (size_t k = 0; k + 1 < d.items.size(); k += 2)
      if (eff(*d.items[k]).kind == K::Str && eff(*d.items[k]).s == key)
        return &eff(*d.items[k + 1]);
  for (const auto &[k, v] : d.setItems)
    if (eff(*k).kind == K::Str && eff(*k).s == key)
      return &eff(*v);
  return nullptr;
}

/// Item size of a NumPy dtype string ("<f8" -> 8, "U10" -> 40); 0 for
/// object and unknown, -1 via `object` for 'O'.
uint64_t numpyItemSize(StringRef descr, bool &object) {
  object = false;
  StringRef t = descr;
  if (!t.empty() && (t[0] == '<' || t[0] == '>' || t[0] == '|' ||
                     t[0] == '=' || t[0] == '!'))
    t = t.drop_front();
  if (t.empty())
    return 0;
  char kind = t[0];
  StringRef digits = t.drop_front();
  // Datetime units: "M8[ns]".
  digits = digits.take_until([](char c) { return c == '['; });
  uint64_t n = 0;
  if (kind == 'O') {
    object = true;
    return 0;
  }
  static const std::pair<const char *, uint64_t> named[] = {
      {"float64", 8}, {"float32", 4}, {"float16", 2}, {"int64", 8},
      {"int32", 4},   {"int16", 2},   {"int8", 1},    {"uint8", 1},
      {"uint16", 2},  {"uint32", 4},  {"uint64", 8},  {"bool", 1},
      {"complex64", 8}, {"complex128", 16}, {"?", 1}, {"b", 1}, {"B", 1},
  };
  for (auto &[nm, sz] : named)
    if (t == nm)
      return sz;
  if (digits.empty() || digits.getAsInteger(10, n))
    return 0;
  if (kind == 'U')
    return n * 4;
  return n;
}

//===----------------------------------------------------------------------===//
// Analysis
//===----------------------------------------------------------------------===//

class Analyzer {
public:
  Analyzer(ArrayRef<uint8_t> d, StringRef name) : d(d), fileName(name) {}
  ModelFile run();

private:
  ArrayRef<uint8_t> d;
  StringRef fileName;
  ModelFile m;

  void finding(uint64_t off, Severity s, std::string msg) {
    m.findings.push_back({off, s, std::move(msg)});
  }

  PickleUnit &addUnit(std::string name, DecodedPickle p, std::string note = "",
                      bool readByLoader = true) {
    PickleUnit u;
    u.name = std::move(name);
    u.offsetNote = std::move(note);
    u.pickle = std::move(p);
    u.eval = evaluatePickle(u.pickle);
    u.report = analyzePickle(u.pickle, u.eval);
    u.readByLoader = readByLoader;
    m.pickles.push_back(std::move(u));
    return m.pickles.back();
  }

  DecodedPickle decodeJoblibAware(ArrayRef<uint8_t> data, uint64_t start,
                                  uint64_t bias, const std::string &unitName,
                                  const std::string &note);
  /// Decodes consecutive pickles from `start` (plain pickle files, joblib).
  void scanPickles(ArrayRef<uint8_t> data, uint64_t start, uint64_t bias,
                   StringRef prefix, const std::string &note);
  void analyzeZip(const Zip &z);
  void analyzeTorchZip(const Zip &z, StringRef prefix);
  void rejudgeTorchScript(const StringMap<const ZipEntry *> &byName,
                          StringRef prefix);
  void collectTorchTensors(const Value &root,
                           const StringMap<const ZipEntry *> &byName,
                           StringRef prefix);
  bool analyzeLegacyTorch();
  void analyzeNpy(ArrayRef<uint8_t> data, uint64_t bias, StringRef name,
                  const std::string &note);
  void finish();
};

DecodedPickle Analyzer::decodeJoblibAware(ArrayRef<uint8_t> data,
                                          uint64_t start, uint64_t bias,
                                          const std::string &unitName,
                                          const std::string &note) {
  bool joblib = false;
  std::vector<std::pair<std::string, DecodedPickle>> nested;
  std::vector<Finding> skips;
  auto hook = [&](const DecodedPickle &sofar, uint64_t next) -> uint64_t {
    if (!joblib) {
      for (const PickleOp &op : sofar.ops)
        if ((op.arg.type == PickleArg::Type::Str &&
             (op.arg.s == "NumpyArrayWrapper" ||
              op.arg.s2 == "NumpyArrayWrapper")))
          joblib = true;
      if (!joblib)
        return next;
    }
    Evaluation ev = evaluatePickle(sofar);
    if (ev.builds.empty())
      return next;
    const Value &inst = eff(*ev.builds.back().second);
    if (inst.kind != K::Call)
      return next;
    const Value *cls = calleeGlobal(inst);
    if (cls && globalName(*cls) == "copyreg._reconstructor" && inst.args &&
        eff(*inst.args).kind == K::Tuple && !eff(*inst.args).items.empty()) {
      const Value &c = eff(*eff(*inst.args).items[0]);
      cls = c.kind == K::Global ? &c : nullptr;
    }
    if (!cls || !StringRef(cls->name).ends_with("NumpyArrayWrapper") ||
        !StringRef(cls->module).contains("numpy_pickle"))
      return next;
    if (inst.buildStates.empty())
      return next;
    const Value &state = eff(*inst.buildStates.back());
    const Value *shape = lookup(state, "shape");
    const Value *dtype = lookup(state, "dtype");
    const Value *align = lookup(state, "numpy_array_alignment_bytes");
    uint64_t pos = next;
    uint64_t at = pos + bias;
    if (align && align->kind != K::None) {
      if (pos >= data.size())
        return next;
      pos += 1 + data[pos];
    }
    // dtype: numpy.dtype('f8', False, True) with a BUILD state.
    std::string descr;
    if (dtype && dtype->kind == K::Call && dtype->args &&
        eff(*dtype->args).kind == K::Tuple && !eff(*dtype->args).items.empty() &&
        eff(*eff(*dtype->args).items[0]).kind == K::Str)
      descr = eff(*eff(*dtype->args).items[0]).s;
    bool object = false;
    uint64_t item = numpyItemSize(descr, object);
    if (object) {
      // Object arrays are written as a nested pickle.
      DecodedPickle np = decodePickle(data, pos, bias);
      uint64_t endPos = np.end - bias;
      skips.push_back({at, Severity::Info,
                       formatv("joblib object array: nested pickle at {0}",
                               hexOff(pos + bias))
                           .str()});
      nested.push_back({unitName + " (object array at " +
                            hexOff(pos + bias) + ")",
                        std::move(np)});
      return endPos;
    }
    uint64_t count = 1;
    bool ok = item != 0 && shape && shape->kind == K::Tuple;
    if (ok)
      for (const ValueRef &dim : shape->items) {
        const Value &x = eff(*dim);
        if (x.kind != K::Int || x.i < 0 ||
            (x.i && count > UINT64_MAX / uint64_t(x.i))) {
          ok = false;
          break;
        }
        count *= uint64_t(x.i);
      }
    if (!ok || (item && count > UINT64_MAX / item)) {
      skips.push_back({at, Severity::Warning,
                       "joblib array with a shape or dtype that is not "
                       "constant: its data cannot be skipped"});
      return next;
    }
    uint64_t bytes = count * item;
    if (bytes > data.size() - std::min<uint64_t>(pos, data.size())) {
      skips.push_back({at, Severity::Error,
                       formatv("joblib array of {0} bytes runs past the end",
                               bytes)
                           .str()});
      return data.size();
    }
    skips.push_back({at, Severity::Info,
                     formatv("joblib array data: {0} bytes ({1}[{2}]) at {3}",
                             bytes, descr, count, hexOff(pos + bias))
                         .str()});
    return pos + bytes;
  };
  DecodedPickle p = decodePickle(data, start, bias, hook);
  for (Finding &f : skips)
    m.findings.push_back(std::move(f));
  for (auto &[name, np] : nested)
    addUnit(name, std::move(np), note);
  return p;
}

void Analyzer::scanPickles(ArrayRef<uint8_t> data, uint64_t start,
                           uint64_t bias, StringRef prefix,
                           const std::string &note) {
  uint64_t pos = start;
  unsigned k = 0;
  while (pos < data.size()) {
    if (k > 0 && !looksLikePickle(data, pos))
      break;
    std::string name = (prefix + (k ? formatv(" {0}", k + 1).str() : "")).str();
    DecodedPickle p = decodeJoblibAware(data, pos, bias, name, note);
    uint64_t end = p.end - bias;
    bool complete = p.complete;
    addUnit(name, std::move(p), note, k == 0);
    ++k;
    if (!complete || end <= pos)
      return;
    pos = end;
  }
  if (k > 1)
    finding(start + bias, Severity::Warning,
            formatv("{0} pickles concatenated: pickle.load reads only the "
                    "first, other loaders (legacy torch.load) read on",
                    k)
                .str());
  if (pos < data.size()) {
    uint64_t left = data.size() - pos;
    std::string head = toHex(toStringRef(data.slice(pos, std::min<uint64_t>(left, 8))),
                             true);
    finding(pos + bias, Severity::Warning,
            formatv("{0} bytes after the last pickle ({1}...)", left, head)
                .str());
  }
}

void Analyzer::analyzeNpy(ArrayRef<uint8_t> data, uint64_t bias,
                          StringRef name, const std::string &note) {
  // \x93NUMPY major minor, header length (u16 for 1.x, u32 for 2.x/3.x).
  if (data.size() < 10) {
    finding(bias, Severity::Error, (name + ": truncated .npy header").str());
    return;
  }
  unsigned major = data[6], minor = data[7];
  uint64_t hlen, hstart;
  if (major == 1) {
    hlen = rd16(data, 8);
    hstart = 10;
  } else if ((major == 2 || major == 3) && data.size() >= 12) {
    hlen = rd32(data, 8);
    hstart = 12;
  } else {
    finding(bias + 6, Severity::Error,
            formatv("{0}: unknown .npy version {1}.{2}", name, major, minor)
                .str());
    return;
  }
  if (hstart + hlen > data.size()) {
    finding(bias + 8, Severity::Error,
            (name + ": .npy header runs past the end").str());
    return;
  }
  StringRef header(reinterpret_cast<const char *>(data.data() + hstart), hlen);
  header = header.trim();
  std::string prefix = name.empty() ? "" : (name + ": ").str();
  m.info.push_back({prefix + "npy version", formatv("{0}.{1}", major, minor)});
  m.info.push_back({prefix + "npy header", header.str()});
  // 'descr': '<f8' (structured dtypes are lists: checked for 'O' only).
  bool object = false;
  std::string descr;
  size_t dp = header.find("'descr':");
  if (dp != StringRef::npos) {
    StringRef rest = header.drop_front(dp + 8).ltrim();
    if (rest.starts_with("'")) {
      descr = rest.drop_front().take_until([](char c) { return c == '\''; }).str();
      numpyItemSize(descr, object);
    } else {
      StringRef list = rest.take_until([](char c) { return c == '}'; });
      object = list.contains("'O") || list.contains("'|O");
    }
  }
  uint64_t dataStart = hstart + hlen;
  if (object) {
    finding(bias, Severity::Info,
            prefix + "object array: the data is a pickle (np.load needs "
                     "allow_pickle=True)");
    scanPickles(data, dataStart, bias,
                name.empty() ? "npy object array" : name, note);
    return;
  }
  // Size check for plain arrays.
  size_t sp = header.find("'shape':");
  bool isObj;
  uint64_t item = numpyItemSize(descr, isObj);
  if (sp != StringRef::npos && item) {
    StringRef sh = header.drop_front(sp + 8).ltrim();
    if (sh.consume_front("(")) {
      sh = sh.take_until([](char c) { return c == ')'; });
      uint64_t count = 1;
      SmallVector<StringRef, 4> dims;
      sh.split(dims, ',', -1, false);
      bool ok = true;
      for (StringRef dim : dims) {
        uint64_t v;
        if (dim.trim().getAsInteger(10, v) || (v && count > UINT64_MAX / v)) {
          ok = false;
          break;
        }
        count *= v;
      }
      if (ok && count <= UINT64_MAX / item) {
        uint64_t want = count * item, have = data.size() - dataStart;
        if (want != have)
          finding(bias + dataStart,
                  want > have ? Severity::Error : Severity::Warning,
                  formatv("{0}array data is {1} bytes, the header says {2}",
                          prefix, have, want)
                      .str());
      }
    }
  }
}

bool Analyzer::analyzeLegacyTorch() {
  // A magic number pickle, a protocol version pickle, sys_info, the data
  // pickle, the storage keys pickle, then the raw storages.
  DecodedPickle magic = decodePickle(d, 0);
  if (!magic.complete)
    return false;
  Evaluation me = evaluatePickle(magic);
  if (!me.result || me.result->kind != K::BigInt ||
      me.result->s != "119547037146038801333356")
    return false;
  m.format = "PyTorch legacy";
  static const char *roles[] = {"magic number", "protocol version",
                                "sys_info", "data", "storage keys"};
  uint64_t pos = 0;
  std::vector<std::string> keys;
  bool littleEndian = true;
  for (unsigned k = 0; k < 5; ++k) {
    if (pos >= d.size() || !looksLikePickle(d, pos)) {
      finding(pos, Severity::Error,
              formatv("legacy format: the {0} pickle is missing", roles[k])
                  .str());
      return true;
    }
    DecodedPickle p = decodePickle(d, pos);
    bool complete = p.complete;
    uint64_t end = p.end;
    PickleUnit &u = addUnit((Twine("legacy: ") + roles[k]).str(), std::move(p));
    if (k == 1 && u.eval.result && u.eval.result->kind == K::Int)
      m.info.push_back({"protocol version", std::to_string(u.eval.result->i)});
    if (k == 2 && u.eval.result) {
      if (const Value *le = lookup(*u.eval.result, "little_endian"))
        if (le->kind == K::Bool)
          littleEndian = le->i;
      m.info.push_back(
          {"sys_info", valueExpr(*u.eval.result, PrintOptions{80, 16, true, 2000})});
    }
    if (k == 4 && u.eval.result && eff(*u.eval.result).kind == K::List)
      for (const ValueRef &v : eff(*u.eval.result).items)
        if (eff(*v).kind == K::Str)
          keys.push_back(eff(*v).s);
    if (!complete)
      return true;
    pos = end;
  }
  // Storages: int64 element count, then the elements.
  m.storages = collectStorages(m.pickles[3].eval);
  std::map<std::string, const StorageRef *> byKey;
  for (const StorageRef &s : m.storages)
    byKey[s.key] = &s;
  for (const std::string &key : keys) {
    if (pos + 8 > d.size()) {
      finding(pos, Severity::Error,
              "legacy format: storage " + key + " is missing (file ends)");
      return true;
    }
    uint64_t numel = rd64(d, pos);
    if (!littleEndian)
      numel = byteswap(numel);
    auto it = byKey.find(key);
    unsigned es = it != byKey.end() ? torchElementSize(it->second->type) : 0;
    if (!es) {
      finding(pos, Severity::Error,
              "legacy format: storage " + key +
                  " has no known element type: the rest cannot be located");
      return true;
    }
    if (numel > (d.size() - pos - 8) / es) {
      finding(pos, Severity::Error,
              formatv("legacy format: storage {0} ({1} elements) runs past "
                      "the end",
                      key, numel)
                  .str());
      return true;
    }
    ContainerEntry ce;
    ce.name = "storage " + key;
    ce.offset = pos;
    ce.dataOffset = pos + 8;
    ce.size = ce.compressedSize = numel * es;
    m.entries.push_back(ce);
    if (it != byKey.end())
      const_cast<StorageRef *>(it->second)->entry = ce.name;
    pos += 8 + numel * es;
  }
  if (pos < d.size()) {
    if (looksLikePickle(d, pos)) {
      finding(pos, Severity::Warning,
              "data after the last storage: legacy torch.load does not read "
              "it, other tools may");
      uint64_t before = m.pickles.size();
      scanPickles(d, pos, 0, "after the storages", "");
      for (uint64_t k = before; k < m.pickles.size(); ++k)
        m.pickles[k].readByLoader = false;
    } else {
      finding(pos, Severity::Warning,
              formatv("{0} bytes after the last storage", d.size() - pos)
                  .str());
    }
  }
  return true;
}

/// TorchScript archives are read by torch.jit.load's C++ unpickler, which
/// imports no Python: it resolves `__torch__.*` to the classes compiled
/// from the archive's code/, `torch.jit._pickle.*` and a few torch names to
/// its own handlers, and refuses anything else. The code itself (which
/// runs: __setstate__ methods at load, forward later) is what matters, and
/// it is not analyzed yet.
void Analyzer::rejudgeTorchScript(const StringMap<const ZipEntry *> &byName,
                                  StringRef prefix) {
  // The code: every .py under code/ (the .debug_pkl files beside them hold
  // source ranges for error messages, read by the same C++ unpickler).
  std::vector<ts::CodeFile> files;
  std::string codeDir = (prefix + "code/").str();
  for (const auto &kv : byName) {
    StringRef n = kv.first();
    if (!n.starts_with(codeDir) || !n.ends_with(".py"))
      continue;
    std::vector<uint8_t> st;
    ArrayRef<uint8_t> data;
    std::string err;
    if (!entryData(d, *kv.second, st, data, err)) {
      finding(kv.second->e.offset, Severity::Error,
              ("code file " + n + ": " + err).str());
      continue;
    }
    files.push_back({n.drop_front(codeDir.size()).str(),
                     std::string(data.begin(), data.end()),
                     kv.second->e.offset});
  }
  std::sort(files.begin(), files.end(),
            [](const ts::CodeFile &a, const ts::CodeFile &b) {
              return a.entryOffset < b.entryOffset;
            });
  m.torchScript = std::make_shared<ts::Report>(ts::analyze(std::move(files)));
  const ts::Report &code = *m.torchScript;
  static const char *builtin[] = {
      "torch._utils._rebuild_tensor_v2", "torch._utils._rebuild_qtensor",
      "torch._utils._rebuild_sparse_tensor", "collections.OrderedDict",
      "builtins.set", "torch.device", "torch.Size"};
  for (PickleUnit &u : m.pickles) {
    if (!StringRef(u.name).starts_with(prefix))
      continue;
    PickleReport &r = u.report;
    r.verdict = Verdict::Allowed;
    for (CalleeReport &c : r.callees) {
      StringRef n = c.name;
      bool known = false;
      for (const char *b : builtin)
        known |= n == b;
      if (n.starts_with("__torch__.")) {
        // __torch__.a.b.Class is defined in code/__torch__/a/b.py.
        StringRef mod = n.rsplit('.').first;
        std::string file = (prefix + "code/" + mod + ".py").str();
        std::replace(file.begin() + prefix.size() + 5, file.end() - 3, '.', '/');
        if (byName.count(file)) {
          c.verdict = Verdict::Allowed;
          c.why = "TorchScript class compiled from " + file.substr(prefix.size());
        } else {
          c.verdict = Verdict::Unknown;
          c.why = "TorchScript class with no code/ file (" +
                  file.substr(prefix.size()) + "): torch.jit.load fails";
        }
      } else if (n.starts_with("torch.jit._pickle.") ||
                 (n.starts_with("torch.") && n.ends_with("Storage")) || known) {
        c.verdict = Verdict::Allowed;
        c.why = "handled by the TorchScript unpickler itself";
      } else {
        if (c.verdict == Verdict::Dangerous && !c.offsets.empty())
          finding(c.offsets.front(), Severity::Warning,
                  c.name + " in a TorchScript archive: torch.jit.load "
                           "refuses it, but Python's pickle would call it ("
                           "torch.load if constants.pkl were removed)");
        c.verdict = Verdict::Unknown;
        c.why = "not a name the TorchScript unpickler knows: torch.jit.load "
                "refuses the archive (no Python is imported)";
      }
      r.verdict = std::max(r.verdict, c.verdict);
    }
    for (const Finding &f : r.reasons)
      if (f.severity != Severity::Info)
        r.verdict = std::max(r.verdict, Verdict::Unknown);
    r.weightsOnlyLoads = false;
    r.weightsOnlyReject =
        "a TorchScript archive: torch.load(weights_only=True) refuses it";
  }
  // The code runs (class __setstate__ while loading, methods when the
  // model is used): its verdict counts for the archive.
  m.verdict = std::max(m.verdict, code.verdict);
  for (const ts::CodeFinding &f : code.findings)
    if (f.severity != Severity::Info)
      finding(code.files[f.at.file].entryOffset, f.severity,
              formatv("code/{0}:{1}: {2}", code.files[f.at.file].name,
                      f.at.line, f.message)
                  .str());
}

/// The tensors a torch checkpoint rebuilds, named by their path through
/// dicts, OrderedDicts, object states and lists ("model.sa1.mlp.0.weight").
void Analyzer::collectTorchTensors(const Value &root,
                                   const StringMap<const ZipEntry *> &byName,
                                   StringRef prefix) {
  DenseSet<const Value *> seen;
  std::function<void(const Value &, const std::string &, unsigned)> walk =
      [&](const Value &v0, const std::string &path, unsigned depth) {
        const Value &v = eff(v0);
        if (depth > 64 || m.tensors.size() >= 1000000 ||
            !seen.insert(&v).second)
          return;
        auto join = [&](const std::string &k) {
          return path.empty() ? k : path + "." + k;
        };
        auto keyText = [&](const Value &k) -> std::string {
          const Value &e = eff(k);
          if (e.kind == K::Str)
            return e.s;
          if (e.kind == K::Int)
            return std::to_string(e.i);
          return "?";
        };
        if (v.kind == K::Dict) {
          for (size_t k = 0; k + 1 < v.items.size(); k += 2)
            walk(*v.items[k + 1], join(keyText(*v.items[k])), depth + 1);
        } else if (v.kind == K::Tuple || v.kind == K::List) {
          for (size_t k = 0; k < v.items.size(); ++k)
            walk(*v.items[k], join(std::to_string(k)), depth + 1);
          for (size_t k = 0; k < v.appended.size(); ++k)
            walk(*v.appended[k], join(std::to_string(v.items.size() + k)),
                 depth + 1);
        } else if (v.kind == K::Call) {
          const Value *g = calleeGlobal(v);
          std::string f = g ? globalName(*g) : "";
          const Value *args = v.args ? &eff(*v.args) : nullptr;
          if (args && args->kind == K::Tuple &&
              (f == "torch._utils._rebuild_parameter" ||
               f == "torch._utils._rebuild_parameter_with_state")) {
            if (!args->items.empty())
              walk(*args->items[0], path, depth + 1);
            return;
          }
          if (args && args->kind == K::Tuple && args->items.size() >= 4 &&
              (f == "torch._utils._rebuild_tensor_v2" ||
               f == "torch._utils._rebuild_tensor" ||
               f == "torch._utils._rebuild_tensor_v3") &&
              eff(*args->items[0]).kind == K::PersistentRef &&
              eff(*args->items[0]).pid) {
            const Value &pid = eff(*eff(*args->items[0]).pid);
            if (pid.kind != K::Tuple || pid.items.size() < 5)
              return;
            const Value &type = eff(*pid.items[1]), &key = eff(*pid.items[2]);
            const Value &off = eff(*args->items[1]),
                        &size = eff(*args->items[2]),
                        &stride = eff(*args->items[3]);
            TensorInfo t;
            t.name = path.empty() ? "tensor" : path;
            t.dtype = type.kind == K::Global ? torchStorageDtype(type.name) : "";
            if (t.dtype.empty())
              t.dtype = type.kind == K::Global ? type.name : "?";
            t.infoOffset = v.offset;
            t.elements = 1;
            bool contiguous = size.kind == K::Tuple && stride.kind == K::Tuple &&
                              size.items.size() == stride.items.size();
            if (size.kind == K::Tuple)
              for (const ValueRef &d : size.items) {
                const Value &e = eff(*d);
                int64_t n = e.kind == K::Int ? e.i : -1;
                t.shape.push_back(n);
                t.elements = n >= 0 ? t.elements * uint64_t(n) : 0;
              }
            if (contiguous) {
              int64_t expect = 1;
              for (size_t k = size.items.size(); k-- > 0;) {
                const Value &sz = eff(*size.items[k]), &st = eff(*stride.items[k]);
                if (sz.kind != K::Int || st.kind != K::Int)
                  contiguous = false;
                else if (sz.i != 1 && st.i != expect)
                  contiguous = false;
                else
                  expect *= sz.i;
              }
            }
            std::string skey = key.kind == K::Str ? key.s : "?";
            int64_t eoff = off.kind == K::Int ? off.i : 0;
            t.where = "data/" + skey + (eoff ? formatv(" +{0}", eoff).str() : "");
            unsigned bits = dtypeBits(t.dtype);
            auto it = byName.find((prefix + "data/" + skey).str());
            if (bits && it != byName.end()) {
              const ZipEntry &ze = *it->second;
              uint64_t es = bits / 8;
              t.offset = ze.e.dataOffset + uint64_t(eoff) * es;
              t.bytes = t.elements * es;
              t.readable = contiguous && ze.localOk && ze.e.method == 0 &&
                           eoff >= 0 &&
                           uint64_t(eoff) * es + t.bytes <= ze.e.size;
              if (!contiguous)
                t.where += " (strided)";
              else if (ze.e.method != 0)
                t.where += " (compressed)";
            }
            m.tensors.push_back(std::move(t));
            return;
          }
          for (const auto &[k, val] : v.setItems)
            walk(*val, join(keyText(*k)), depth + 1);
          for (const ValueRef &st : v.buildStates)
            walk(*st, path, depth + 1);
          for (size_t k = 0; k < v.appended.size(); ++k)
            walk(*v.appended[k], join(std::to_string(k)), depth + 1);
        }
        // Dicts filled by SETITEMS after creation.
        if (v.kind == K::Dict)
          for (const auto &[k, val] : v.setItems)
            walk(*val, join(keyText(*k)), depth + 1);
      };
  walk(root, "", 0);
}

void Analyzer::analyzeTorchZip(const Zip &z, StringRef prefix) {
  StringMap<const ZipEntry *> byName;
  for (const ZipEntry &ze : z.entries)
    byName.try_emplace(ze.e.name, &ze);
  auto text = [&](StringRef name) -> std::string {
    auto it = byName.find(name);
    if (it == byName.end())
      return "";
    std::vector<uint8_t> st;
    ArrayRef<uint8_t> data;
    std::string err;
    if (!entryData(d, *it->second, st, data, err) || data.size() > 256)
      return "";
    return StringRef(reinterpret_cast<const char *>(data.data()), data.size())
        .trim()
        .str();
  };
  std::string v = text((prefix + "version").str());
  if (!v.empty())
    m.info.push_back({"version", v});
  std::string bo = text((prefix + "byteorder").str());
  if (!bo.empty())
    m.info.push_back({"byteorder", bo});
  unsigned code = 0;
  for (const ZipEntry &ze : z.entries)
    if (StringRef(ze.e.name).starts_with((prefix + "code/").str()))
      ++code;
  if (code) {
    m.format = "TorchScript zip";
    m.info.push_back(
        {"TorchScript", formatv("{0} code files", code)});
    // torch.load hands an archive to torch.jit.load only if it has
    // constants.pkl (torch.serialization._is_torchscript_zip); otherwise
    // data.pkl goes through Python's unpickler.
    if (byName.count((prefix + "constants.pkl").str()))
      rejudgeTorchScript(byName, prefix);
    else
      finding(0, Severity::Warning,
              "code/ without constants.pkl: torch.load does not treat it as "
              "TorchScript and unpickles data.pkl with Python's pickle");
  }
  // Tensors by state-dict name.
  for (PickleUnit &u : m.pickles)
    if (StringRef(u.name) == (prefix + "data.pkl").str() && u.eval.result)
      collectTorchTensors(*u.eval.result, byName, prefix);
  // Storages of the data pickle.
  for (PickleUnit &u : m.pickles) {
    if (!StringRef(u.name).ends_with("data.pkl"))
      continue;
    for (StorageRef s : collectStorages(u.eval)) {
      std::string entry = (prefix + "data/" + s.key).str();
      auto it = byName.find(entry);
      if (it == byName.end()) {
        finding(0, Severity::Error,
                "storage " + s.key + " referenced by " + u.name +
                    " has no entry " + entry);
      } else {
        s.entry = entry;
        unsigned es = torchElementSize(s.type);
        if (es && s.numel && it->second->e.size / es < s.numel)
          finding(it->second->e.offset, Severity::Error,
                  formatv("storage {0}: {1} elements of {2} bytes, the entry "
                          "holds {3} bytes",
                          s.key, s.numel, es, it->second->e.size)
                      .str());
      }
      m.storages.push_back(std::move(s));
    }
  }
  std::set<std::string> used;
  for (const StorageRef &s : m.storages)
    used.insert(s.entry);
  unsigned unused = 0;
  for (const ZipEntry &ze : z.entries)
    if (StringRef(ze.e.name).starts_with((prefix + "data/").str()) &&
        !used.count(ze.e.name))
      ++unused;
  if (unused)
    finding(0, Severity::Info,
            formatv("{0} storage entries no pickle references", unused).str());
}

void Analyzer::analyzeZip(const Zip &z) {
  m.format = "zip";
  StringMap<unsigned> names;
  for (const ZipEntry &ze : z.entries) {
    m.entries.push_back(ze.e);
    if (++names[ze.e.name] == 2)
      finding(ze.e.offset, Severity::Warning,
              "duplicate entry " + ze.e.name +
                  ": readers disagree on which one is used");
  }

  // Bytes that belong to no entry (prepended data, gaps, hidden payloads).
  std::vector<std::pair<uint64_t, uint64_t>> ranges;
  for (const ZipEntry &ze : z.entries)
    if (ze.localOk) {
      uint64_t end = ze.e.dataOffset + ze.e.compressedSize;
      if (ze.flags & 8) { // data descriptor
        if (end + 4 <= d.size() && rd32(d, end) == 0x08074b50)
          end += 4;
        end += ze.e.size > 0xFFFFFFFF ? 20 : 12;
      }
      ranges.push_back({ze.e.offset, std::min<uint64_t>(end, d.size())});
    }
  ranges.push_back({z.cdOffset, z.cdOffset + z.cdSize});
  // Zip64 records sit between the central directory and the EOCD.
  ranges.push_back({z.cdOffset + z.cdSize, d.size()});
  std::sort(ranges.begin(), ranges.end());
  uint64_t cur = 0;
  for (auto [b, e] : ranges) {
    if (b > cur) {
      finding(cur, Severity::Warning,
              formatv("{0} bytes at {1} belong to no zip entry", b - cur,
                      hexOff(cur))
                  .str());
      if (looksLikePickle(d, cur)) {
        uint64_t before = m.pickles.size();
        scanPickles(d.slice(0, b), cur, 0,
                    "outside the zip entries at " + hexOff(cur), "");
        for (uint64_t k = before; k < m.pickles.size(); ++k)
          m.pickles[k].readByLoader = false;
      }
    }
    cur = std::max(cur, e);
  }

  // Pickles and arrays inside.
  std::vector<const ZipEntry *> pkls, npys;
  for (const ZipEntry &ze : z.entries) {
    StringRef n = ze.e.name;
    if (n.ends_with(".pkl"))
      pkls.push_back(&ze);
    else if (n.ends_with(".npy"))
      npys.push_back(&ze);
  }
  for (const ZipEntry *ze : pkls) {
    std::vector<uint8_t> st;
    ArrayRef<uint8_t> data;
    std::string err;
    if (!entryData(d, *ze, st, data, err)) {
      finding(ze->e.offset, Severity::Error, ze->e.name + ": " + err);
      continue;
    }
    bool stored = ze->e.method == 0;
    std::string note = stored ? "" : "offsets inside the decompressed entry";
    uint64_t before = m.pickles.size();
    scanPickles(data, 0, stored ? ze->e.dataOffset : 0, ze->e.name, note);
    (void)before;
  }
  for (const ZipEntry *ze : npys) {
    std::vector<uint8_t> st;
    ArrayRef<uint8_t> data;
    std::string err;
    if (!entryData(d, *ze, st, data, err)) {
      finding(ze->e.offset, Severity::Error, ze->e.name + ": " + err);
      continue;
    }
    if (data.size() < 6 || memcmp(data.data(), "\x93NUMPY", 6) != 0) {
      finding(ze->e.offset, Severity::Warning,
              ze->e.name + ": not a .npy file");
      continue;
    }
    bool stored = ze->e.method == 0;
    analyzeNpy(data, stored ? ze->e.dataOffset : 0, ze->e.name,
               stored ? "" : "offsets inside the decompressed entry");
  }
  if (!npys.empty() && pkls.empty())
    m.format = "NumPy .npz";

  // Keras v3: config.json (the model), metadata.json, model.weights.h5.
  const ZipEntry *config = nullptr, *metadata = nullptr;
  for (const ZipEntry &ze : z.entries) {
    if (ze.e.name == "config.json")
      config = &ze;
    else if (ze.e.name == "metadata.json")
      metadata = &ze;
  }
  if (config && pkls.empty()) {
    m.format = "Keras v3";
    std::vector<uint8_t> st;
    ArrayRef<uint8_t> data;
    std::string err;
    if (metadata && entryData(d, *metadata, st, data, err)) {
      if (auto v = json::parse(StringRef(
              reinterpret_cast<const char *>(data.data()), data.size()))) {
        if (const json::Object *o = v->getAsObject())
          for (const char *k : {"keras_version", "date_saved"})
            if (auto x = o->getString(k))
              m.info.push_back({k, x->str()});
      } else {
        consumeError(v.takeError());
      }
    }
    st.clear();
    if (!entryData(d, *config, st, data, err)) {
      finding(config->e.offset, Severity::Error, "config.json: " + err);
    } else {
      m.keras = std::make_shared<keras::Report>(keras::analyze(
          StringRef(reinterpret_cast<const char *>(data.data()), data.size()),
          config->e.offset, "config.json"));
      for (const Finding &f : m.keras->findings)
        m.findings.push_back(f);
    }
  }

  // torch.save layout: <prefix>/data.pkl next to <prefix>/data/<key>.
  std::vector<std::string> prefixes;
  for (const ZipEntry *ze : pkls) {
    StringRef n = ze->e.name;
    if (n == "data.pkl" || n.ends_with("/data.pkl"))
      prefixes.push_back(n.drop_back(8).str());
  }
  if (prefixes.size() > 1)
    finding(0, Severity::Warning,
            formatv("{0} data.pkl entries: which one torch.load reads depends "
                    "on the archive's first entry",
                    prefixes.size())
                .str());
  if (!prefixes.empty()) {
    m.format = "PyTorch zip";
    analyzeTorchZip(z, prefixes.front());
    unsigned other = 0;
    for (const ZipEntry *ze : pkls) {
      StringRef n = ze->e.name;
      if (!n.ends_with("data.pkl") && !n.ends_with("constants.pkl") &&
          !(StringRef(m.format).contains("TorchScript") &&
            n.ends_with("traced_inputs.pkl")))
        ++other;
    }
    if (other)
      finding(0, Severity::Warning,
              formatv("{0} more .pkl entries besides data.pkl", other).str());
  }
}

void Analyzer::finish() {
  m.verdict = Verdict::Allowed;
  for (const PickleUnit &u : m.pickles) {
    m.verdict = std::max(m.verdict, u.report.verdict);
    if (u.readByLoader && !u.report.weightsOnlyLoads && m.weightsOnlyLoads) {
      m.weightsOnlyLoads = false;
      m.weightsOnlyReject = u.report.weightsOnlyReject;
    }
  }
  if (m.pickles.empty())
    m.weightsOnlyLoads = true;
  if (m.torchScript)
    m.verdict = std::max(m.verdict, m.torchScript->verdict);
  if (m.keras)
    m.verdict = std::max(m.verdict, m.keras->verdict);
}

/// safetensors: u64 header length, a JSON header, the tensor bytes. Holds
/// no code; checked as the safetensors library checks it (offsets
/// contiguous from 0 to the end of the file, sizes from dtype x shape).
static bool looksLikeSafetensors(ArrayRef<uint8_t> d) {
  if (d.size() < 10)
    return false;
  uint64_t n = 0;
  for (int k = 7; k >= 0; --k)
    n = n << 8 | d[k];
  return n >= 2 && n <= d.size() - 8 && d[8] == '{';
}

static void analyzeSafetensors(ArrayRef<uint8_t> d, ModelFile &m) {
  auto finding = [&](uint64_t off, Severity s, const Twine &msg) {
    m.findings.push_back({off, s, msg.str()});
  };
  uint64_t n = 0;
  for (int k = 7; k >= 0; --k)
    n = n << 8 | d[k];
  StringRef header(reinterpret_cast<const char *>(d.data() + 8), n);
  if (n > 100 * 1024 * 1024)
    finding(0, Severity::Warning,
            formatv("header of {0} bytes (the safetensors library refuses "
                    "more than 100 MB)",
                    n));
  auto parsed = json::parse(header.rtrim(' '));
  if (!parsed) {
    finding(8, Severity::Error,
            "header is not valid JSON: " + toString(parsed.takeError()));
    return;
  }
  const json::Object *o = parsed->getAsObject();
  if (!o) {
    finding(8, Severity::Error, "header is not a JSON object");
    return;
  }
  // Size in bits per element.
  static const std::pair<const char *, unsigned> dtypes[] = {
      {"BOOL", 8},     {"U8", 8},       {"I8", 8},       {"F8_E5M2", 8},
      {"F8_E4M3", 8},  {"F8_E8M0", 8},  {"I16", 16},     {"U16", 16},
      {"F16", 16},     {"BF16", 16},    {"I32", 32},     {"U32", 32},
      {"F32", 32},     {"I64", 64},     {"U64", 64},     {"F64", 64},
      {"C64", 64},     {"F4", 4},       {"F6_E2M3", 6},  {"F6_E3M2", 6}};
  uint64_t dataStart = 8 + n, dataSize = d.size() - dataStart;
  struct T {
    std::string name;
    uint64_t begin, end;
  };
  std::vector<T> ts;
  std::map<std::string, std::pair<unsigned, uint64_t>> mix;
  uint64_t params = 0;
  for (const auto &kv : *o) {
    std::string name = kv.first.str();
    if (name == "__metadata__") {
      const json::Object *md = kv.second.getAsObject();
      if (!md) {
        finding(8, Severity::Error, "__metadata__ is not an object");
        continue;
      }
      for (const auto &mkv : *md) {
        auto v = mkv.second.getAsString();
        if (!v)
          finding(8, Severity::Warning,
                  "__metadata__." + mkv.first.str() +
                      " is not a string (the safetensors library refuses it)");
        else
          m.info.push_back({"metadata " + mkv.first.str(),
                            pyStrRepr(*v, 120)});
      }
      continue;
    }
    std::string label = "tensor " + pyStrRepr(name, 60);
    const json::Object *t = kv.second.getAsObject();
    if (!t) {
      finding(8, Severity::Error, label + ": not an object");
      continue;
    }
    auto dt = t->getString("dtype");
    const json::Array *shape = t->getArray("shape");
    const json::Array *offs = t->getArray("data_offsets");
    if (!dt || !shape || !offs || offs->size() != 2) {
      finding(8, Severity::Error,
              label + ": needs dtype, shape and data_offsets [begin, end]");
      continue;
    }
    unsigned bits = 0;
    for (auto &[dn, b] : dtypes)
      if (*dt == dn)
        bits = b;
    if (!bits)
      finding(8, Severity::Warning, label + ": unknown dtype " + dt->str());
    uint64_t numel = 1;
    bool ok = true;
    for (const json::Value &dim : *shape) {
      auto v = dim.getAsInteger();
      if (!v || *v < 0) {
        finding(8, Severity::Error, label + ": shape entry is not a "
                                            "non-negative integer");
        ok = false;
        break;
      }
      if (*v && numel > UINT64_MAX / uint64_t(*v) / 64) {
        finding(8, Severity::Error, label + ": element count overflows");
        ok = false;
        break;
      }
      numel *= uint64_t(*v);
    }
    auto b = (*offs)[0].getAsInteger(), e = (*offs)[1].getAsInteger();
    if (!b || !e || *b < 0 || *e < *b) {
      finding(8, Severity::Error, label + ": bad data_offsets");
      continue;
    }
    if (uint64_t(*e) > dataSize)
      finding(8, Severity::Error,
              label + formatv(": data [{0}, {1}) runs past the end of the "
                              "file (data section of {2} bytes)",
                              *b, *e, dataSize));
    if (ok && bits && (numel * bits + 7) / 8 != uint64_t(*e - *b))
      finding(8, Severity::Error,
              label + formatv(": {0} x {1} needs {2} bytes, data_offsets "
                              "give {3}",
                              dt->str(), numel, (numel * bits + 7) / 8,
                              *e - *b));
    if (ok)
      params += numel;
    auto &mx = mix[dt->str()];
    ++mx.first;
    mx.second += uint64_t(*e - *b);
    ts.push_back({name, uint64_t(*b), uint64_t(*e)});
    TensorInfo ti;
    ti.name = name;
    ti.dtype = dt->str();
    if (ok)
      for (const json::Value &dim : *shape)
        ti.shape.push_back(*dim.getAsInteger());
    ti.elements = ok ? numel : 0;
    ti.offset = dataStart + uint64_t(*b);
    ti.bytes = uint64_t(*e - *b);
    ti.readable = ok && uint64_t(*e) <= dataSize;
    ti.infoOffset = 8;
    m.tensors.push_back(std::move(ti));
  }
  std::sort(m.tensors.begin(), m.tensors.end(),
            [](const TensorInfo &a, const TensorInfo &b) {
              return a.offset < b.offset;
            });
  // Contiguous from 0, no gaps, no overlaps, nothing after the last.
  std::sort(ts.begin(), ts.end(),
            [](const T &a, const T &b) { return a.begin < b.begin; });
  uint64_t at = 0;
  for (const T &t : ts) {
    if (t.begin < at)
      finding(dataStart + t.begin, Severity::Error,
              "tensor " + pyStrRepr(t.name, 60) + " overlaps the one before");
    else if (t.begin > at)
      finding(dataStart + at, Severity::Warning,
              formatv("{0} bytes before tensor {1} belong to no tensor (the "
                      "safetensors library refuses gaps)",
                      t.begin - at, pyStrRepr(t.name, 60))
                  .str());
    at = std::max(at, t.end);
  }
  if (at < dataSize)
    finding(dataStart + at, Severity::Warning,
            formatv("{0} bytes after the last tensor belong to no tensor",
                    dataSize - at)
                .str());
  m.info.push_back({"header", formatv("{0} bytes, data at 0x{1:x-}", n,
                                      dataStart)});
  m.info.push_back({"tensors", std::to_string(ts.size())});
  m.info.push_back({"parameters", std::to_string(params)});
  std::string mixText;
  for (auto &[dn, cb] : mix)
    mixText += formatv("{0}{1} x{2} ({3} bytes)", mixText.empty() ? "" : ", ",
                       dn, cb.first, cb.second)
                   .str();
  if (!mixText.empty())
    m.info.push_back({"dtypes", mixText});
}

ModelFile Analyzer::run() {
  if (isGguf(d)) {
    m.format = "GGUF";
    m.gguf = std::make_shared<GgufFile>(parseGguf(d));
    m.findings = m.gguf->findings;
    m.verdict = Verdict::Allowed;
    for (auto &[name, text] : ggufChatTemplates(*m.gguf)) {
      ModelFile::ChatTemplate t;
      t.name = name;
      t.text = text;
      t.lint = jinja::lint(text);
      m.verdict = std::max(m.verdict, t.lint.verdict);
      m.templates.push_back(std::move(t));
    }
    return std::move(m);
  }
  if (onnx::looksLikeOnnx(d) ||
      (StringRef(fileName).ends_with_insensitive(".onnx") && !d.empty() &&
       d[0] != 0x80 && d[0] != 'P')) {
    m.format = "ONNX";
    m.onnx = std::make_shared<onnx::Model>(onnx::parse(d));
    m.findings = m.onnx->findings;
    m.verdict = m.onnx->verdict;
    m.tensors = onnx::tensors(*m.onnx);
    return std::move(m);
  }
  if (d.size() >= 8 && memcmp(d.data(), "\x89HDF\r\n\x1a\n", 8) == 0) {
    m.format = "HDF5";
    uint64_t at = 0;
    std::string config;
    if (keras::findHdf5Config(d, at, config)) {
      m.format = "Keras HDF5";
      m.keras = std::make_shared<keras::Report>(keras::analyze(
          config, at, formatv("model_config attribute at 0x{0:x-}", at).str()));
      m.findings = m.keras->findings;
      m.verdict = m.keras->verdict;
      m.info.push_back({"note", "the config is found by its JSON text; the "
                                "HDF5 structure (weights) is not parsed"});
    } else {
      m.info.push_back({"note", "no Keras model config found (weights only, "
                                "or not a Keras file)"});
    }
    return std::move(m);
  }
  if (looksLikeSafetensors(d)) {
    m.format = "safetensors";
    analyzeSafetensors(d, m);
    m.verdict = Verdict::Allowed;
    return std::move(m);
  }
  if (d.size() >= 4 && rd32(d, 0) == 0x04034b50) {
    Zip z;
    if (parseZip(d, z, m.findings)) {
      analyzeZip(z);
      finish();
      return std::move(m);
    }
  }
  if (d.size() >= 6 && memcmp(d.data(), "\x93NUMPY", 6) == 0) {
    m.format = "NumPy .npy";
    analyzeNpy(d, 0, "", "");
    finish();
    return std::move(m);
  }
  if (d.size() >= 2 && d[0] == 0x78 &&
      (d[1] == 0x01 || d[1] == 0x5E || d[1] == 0x9C || d[1] == 0xDA)) {
    std::vector<uint8_t> out;
    std::string err;
    m.format = "joblib (zlib)";
    if (!inflateData(d, 15, kInflateLimit, out, err)) {
      finding(0, Severity::Error, "zlib: " + err);
    } else {
      m.info.push_back({"decompressed", formatv("{0} bytes", out.size())});
      scanPickles(out, 0, 0, "pickle", "offsets inside the decompressed data");
    }
    finish();
    return std::move(m);
  }
  if (d.size() >= 2 && d[0] == 0x1F && d[1] == 0x8B) {
    std::vector<uint8_t> out;
    std::string err;
    m.format = "joblib (gzip)";
    if (!inflateData(d, 31, kInflateLimit, out, err)) {
      finding(0, Severity::Error, "gzip: " + err);
    } else {
      m.info.push_back({"decompressed", formatv("{0} bytes", out.size())});
      scanPickles(out, 0, 0, "pickle", "offsets inside the decompressed data");
    }
    finish();
    return std::move(m);
  }
  static const std::pair<StringRef, const char *> otherCompression[] = {
      {StringRef("\xFD" "7zXZ", 5), "xz"},
      {StringRef("BZh", 3), "bzip2"},
      {StringRef("\x04\x22\x4D\x18", 4), "lz4"},
      {StringRef("\x28\xB5\x2F\xFD", 4), "zstd"},
  };
  for (auto &[magic, what] : otherCompression)
    if (d.size() >= magic.size() &&
        memcmp(d.data(), magic.data(), magic.size()) == 0) {
      m.format = std::string("compressed (") + what + ")";
      finding(0, Severity::Error,
              std::string(what) +
                  " compression is not supported yet: decompress first");
      finish();
      return std::move(m);
    }
  if (looksLikePickle(d, 0)) {
    if (!analyzeLegacyTorch()) {
      m.format = "pickle";
      scanPickles(d, 0, 0, "pickle", "");
      for (const PickleUnit &u : m.pickles)
        for (const ImportSite &s : u.eval.imports)
          if (StringRef(s.module).starts_with("joblib"))
            m.format = "joblib";
    }
    Zip z;
    std::vector<Finding> f;
    if (parseZip(d, z, f) && !z.entries.empty())
      finding(z.eocd, Severity::Warning,
              formatv("the file also parses as a zip archive ({0} entries): "
                      "zip readers see other content than pickle readers",
                      z.entries.size())
                  .str());
    finish();
    return std::move(m);
  }
  // A zip with data in front (EOCD found, first bytes not PK).
  {
    Zip z;
    std::vector<Finding> f;
    if (parseZip(d, z, f) && !z.entries.empty()) {
      m.findings.insert(m.findings.end(), f.begin(), f.end());
      analyzeZip(z);
      finish();
      return std::move(m);
    }
  }
  m.format = "unknown";
  finding(0, Severity::Error, "not a pickle, zip, NumPy or joblib file");
  finish();
  return std::move(m);
}

} // namespace

ModelFile analyzeModelFile(ArrayRef<uint8_t> data, StringRef fileName) {
  return Analyzer(data, fileName).run();
}

bool looksLikeModelFile(ArrayRef<uint8_t> d) {
  if (isGguf(d) || looksLikeSafetensors(d) || onnx::looksLikeOnnx(d) ||
      (d.size() >= 8 && memcmp(d.data(), "\x89HDF\r\n\x1a\n", 8) == 0))
    return true;
  if (d.size() >= 6 && memcmp(d.data(), "\x93NUMPY", 6) == 0)
    return true;
  if (d.size() >= 2 && d[0] == 0x80 && d[1] <= 5)
    return true;
  if (d.size() >= 4 && rd32(d, 0) == 0x04034b50) {
    Zip z;
    std::vector<Finding> f;
    if (!parseZip(d, z, f))
      return false;
    for (const ZipEntry &ze : z.entries)
      if (StringRef(ze.e.name).ends_with(".pkl") ||
          StringRef(ze.e.name).ends_with(".npy") ||
          ze.e.name == "config.json") // Keras v3
        return true;
  }
  return false;
}

//===----------------------------------------------------------------------===//
// Printing
//===----------------------------------------------------------------------===//

void printModelSummary(const ModelFile &m, raw_ostream &os) {
  os << "format: " << m.format << "\n";
  for (const auto &[k, v] : m.info)
    os << k << ": " << v << "\n";
  if (!m.entries.empty()) {
    os << "entries: " << m.entries.size() << "\n";
    for (const ContainerEntry &e : m.entries)
      os << formatv("  {0,-40} {1,-8} {2,10} bytes at 0x{3:x-}\n", e.name,
                    e.method == 0 ? "stored"
                    : e.method == 8 ? "deflated"
                                    : "method " + std::to_string(e.method),
                    e.size, e.dataOffset);
  }
  if (!m.gguf && !m.onnx && !m.keras && m.format != "safetensors" &&
      m.format != "HDF5")
    os << "pickles: " << m.pickles.size() << "\n";
  for (const PickleUnit &u : m.pickles) {
    os << formatv("  {0}: 0x{1:x-}-0x{2:x-}, protocol {3}, {4} opcodes, {5}",
                  u.name, u.pickle.begin, u.pickle.end,
                  u.pickle.declaredProtocol >= 0
                      ? u.pickle.declaredProtocol
                      : u.pickle.highestProtocol,
                  u.pickle.ops.size(), verdictName(u.report.verdict));
    if (!u.readByLoader)
      os << " (not read by the format's loader)";
    if (!u.offsetNote.empty())
      os << " (" << u.offsetNote << ")";
    os << "\n";
  }
  if (!m.storages.empty()) {
    uint64_t missing = 0;
    for (const StorageRef &s : m.storages)
      missing += s.entry.empty();
    os << "storages: " << m.storages.size();
    if (missing)
      os << " (" << missing << " missing)";
    os << "\n";
  }
  if (m.gguf) {
    printGgufSummary(*m.gguf, os);
    os << "verdict: no code (GGUF holds data only)";
    if (!m.templates.empty())
      os << "; chat template " << verdictName(m.verdict);
    os << "\n";
    for (const ModelFile::ChatTemplate &t : m.templates) {
      os << formatv("  template {0}: {1}, {2} findings{3}\n", t.name,
                    verdictName(t.lint.verdict), t.lint.findings.size(),
                    t.lint.knownAs.empty() ? "" : ", known: " + t.lint.knownAs);
      for (const jinja::Diag &dg : t.lint.findings)
        if (dg.severity != Severity::Info)
          os << formatv("    {0}:{1} {2}: {3}\n", dg.line, dg.col,
                        severityName(dg.severity), dg.message);
    }
  } else if (m.keras) {
    keras::printReport(*m.keras, os);
    os << "verdict: " << verdictName(m.verdict) << "\n";
  } else if (m.onnx) {
    onnx::printSummary(*m.onnx, os);
    os << "verdict: " << verdictName(m.verdict)
       << " (ONNX holds no code: custom operator domains, external data and "
          "the graph are checked)\n";
  } else {
    os << "verdict: "
       << (m.format == "safetensors" ? "no code (safetensors holds data only)"
           : m.format == "HDF5"      ? "no code (HDF5 without a Keras model "
                                       "config)"
           : m.noCode()              ? "no code (no pickle in the file)"
                                     : verdictName(m.verdict))
       << "\n";
  }
  if (!m.noCode()) {
    // The reasons: dangerous and unknown callees.
    for (const PickleUnit &u : m.pickles)
      for (const CalleeReport &c : u.report.callees)
        if (c.verdict != Verdict::Allowed)
          os << formatv("  {0,-9} {1}{2} ({3})\n", verdictName(c.verdict),
                        c.name, c.calls ? "" : " [imported, not called]",
                        c.why);
    for (const PickleUnit &u : m.pickles)
      for (const Finding &f : u.report.reasons)
        os << formatv("  0x{0:x-}: {1}\n", f.offset, f.message);
    if (StringRef(m.format).contains("PyTorch") ||
        StringRef(m.format).contains("TorchScript"))
      os << "weights_only: "
       << (m.weightsOnlyLoads ? "loads"
                              : "rejects (" + m.weightsOnlyReject + ")")
       << "\n";
  }
  std::vector<Finding> all = m.findings;
  for (const PickleUnit &u : m.pickles) {
    for (const Finding &f : u.pickle.findings)
      all.push_back(f);
    for (const Finding &f : u.eval.findings)
      all.push_back(f);
  }
  std::stable_sort(all.begin(), all.end(),
                   [](const Finding &a, const Finding &b) {
                     return a.offset < b.offset;
                   });
  if (!all.empty()) {
    os << "findings: " << all.size() << "\n";
    for (const Finding &f : all)
      os << formatv("  0x{0:x-} {1}: {2}\n", f.offset, severityName(f.severity),
                    f.message);
  }
}

void printModelCalls(const ModelFile &m, raw_ostream &os) {
  for (const PickleUnit &u : m.pickles)
    printPickleCalls(u, os);
}

void printPickleCalls(const PickleUnit &u, raw_ostream &os) {
  {
    os << u.name << ":\n";
    if (u.report.callees.empty())
      os << "  (imports nothing)\n";
    for (const CalleeReport &c : u.report.callees) {
      os << formatv("  {0,-9} {1}", verdictName(c.verdict), c.name);
      if (c.calls)
        os << formatv("  called {0}x", c.calls);
      else
        os << "  imported only";
      os << " at";
      for (size_t k = 0; k < c.offsets.size() && k < 4; ++k)
        os << formatv(" 0x{0:x-}", c.offsets[k]);
      if (c.offsets.size() > 4)
        os << " ...";
      if (c.resultDiscarded)
        os << "  [result unused]";
      if (c.weightsOnly)
        os << "  [weights_only]";
      os << "\n";
      if (!c.via.empty())
        os << "      via " << c.via << "\n";
      for (const std::string &a : c.argSamples)
        os << "      args " << a << "\n";
      if (c.verdict != Verdict::Allowed && !c.why.empty())
        os << "      why: " << c.why << "\n";
    }
  }
}

} // namespace kraftwerk::ml
