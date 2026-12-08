//===- ModelSession.cpp - An open ML model file in Studio -----------------===//

#include "kraftwerk/Service/ModelSession.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/raw_ostream.h"

#include <sqlite3.h>

using namespace kraftwerk::service;
using namespace kraftwerk::ml;
namespace json = llvm::json;
using llvm::formatv;
using llvm::StringRef;

namespace {

std::string u8(StringRef s) { return json::fixUTF8(s); }

const char *sevName(Severity s) { return severityName(s); }

json::Object finding(uint64_t offset, Severity sev, StringRef message,
                     json::Object target) {
  return json::Object{{"offset", int64_t(offset)},
                      {"severity", sevName(sev)},
                      {"message", u8(message)},
                      {"target", std::move(target)}};
}

/// Where a GGUF finding points: the tensor it names, the metadata key whose
/// bytes hold its offset, or else the bytes.
json::Object ggufTarget(const GgufFile &g, const Finding &f) {
  StringRef msg = f.message;
  size_t p = msg.find("tensor '");
  if (p != StringRef::npos) {
    StringRef rest = msg.substr(p + 8);
    size_t q = rest.find('\'');
    if (q != StringRef::npos)
      return json::Object{{"kind", "tensor"}, {"name", u8(rest.take_front(q))}};
  }
  for (size_t k = 0; k < g.kv.size(); ++k) {
    uint64_t end = k + 1 < g.kv.size() ? g.kv[k + 1].offset
                   : g.tensors.empty() ? g.dataStart
                                       : g.tensors.front().infoOffset;
    if (f.offset >= g.kv[k].offset && f.offset < end)
      return json::Object{{"kind", "metadata"}, {"name", u8(g.kv[k].key)}};
  }
  return json::Object{{"kind", "hex"}, {"offset", int64_t(f.offset)}};
}

json::Object lintJson(const jinja::LintReport &r) {
  json::Array findings, emitted;
  for (const jinja::Diag &d : r.findings)
    findings.push_back(json::Object{{"line", int64_t(d.line)},
                                    {"col", int64_t(d.col)},
                                    {"severity", sevName(d.severity)},
                                    {"message", u8(d.message)}});
  for (auto &[line, cond, text] : r.emitted)
    emitted.push_back(json::Object{{"line", int64_t(line)},
                                   {"conditional", cond},
                                   {"text", u8(text)}});
  return json::Object{{"verdict", verdictName(r.verdict)},
                      {"parsed", r.parsed},
                      {"length", int64_t(r.length)},
                      {"depth", int64_t(r.maxDepth)},
                      {"sha256", r.sha256},
                      {"known", u8(r.knownAs)},
                      {"findings", std::move(findings)},
                      {"emitted", std::move(emitted)}};
}

std::string capture(llvm::function_ref<void(llvm::raw_ostream &)> f) {
  std::string s;
  llvm::raw_string_ostream os(s);
  f(os);
  return s;
}

} // namespace

bool ModelSession::looksLikeModel(StringRef path) {
  StringRef ext = llvm::sys::path::extension(path);
  static const char *exts[] = {".pkl", ".pickle", ".pt", ".pth", ".ckpt",
                               ".bin", ".npy", ".npz", ".joblib", ".gguf",
                               ".sav", ".dat", ".model", ".safetensors"};
  bool known = false;
  for (const char *e : exts)
    known |= ext.equals_insensitive(e);
  auto buf = llvm::MemoryBuffer::getFile(path, /*IsText=*/false,
                                         /*RequiresNullTerminator=*/false);
  if (!buf)
    return false;
  llvm::ArrayRef<uint8_t> d(
      reinterpret_cast<const uint8_t *>((*buf)->getBufferStart()),
      (*buf)->getBufferSize());
  if (isGguf(d))
    return true;
  // Executables are never models, whatever their name.
  StringRef head = (*buf)->getBuffer().take_front(4);
  if (head.starts_with("\x7f" "ELF") || head.starts_with("MZ") ||
      head == "\xcf\xfa\xed\xfe" || head == "\xca\xfe\xba\xbe" ||
      head == "dex\n")
    return false;
  return known && looksLikeModelFile(d);
}

llvm::Expected<std::unique_ptr<ModelSession>>
ModelSession::open(const std::string &path) {
  auto buf = llvm::MemoryBuffer::getFile(path, /*IsText=*/false,
                                         /*RequiresNullTerminator=*/false);
  if (!buf)
    return llvm::createStringError(buf.getError(), "cannot read " + path);
  auto s = std::unique_ptr<ModelSession>(new ModelSession());
  s->filePath = path;
  s->buffer = std::move(*buf);
  s->model = analyzeModelFile(s->bytes(), path);
  s->openDatabase();
  return s;
}

ModelSession::~ModelSession() {
  if (db)
    sqlite3_close(db);
}

std::string ModelSession::name() const {
  return llvm::sys::path::filename(filePath).str();
}

llvm::ArrayRef<uint8_t> ModelSession::bytes() const {
  return {reinterpret_cast<const uint8_t *>(buffer->getBufferStart()),
          buffer->getBufferSize()};
}

int ModelSession::findPickle(StringRef which) const {
  if (model.pickles.empty())
    return -1;
  if (which.empty())
    return 0;
  for (size_t k = 0; k < model.pickles.size(); ++k)
    if (model.pickles[k].name == which)
      return int(k);
  unsigned n = 0;
  if (!which.getAsInteger(10, n) && n >= 1 && n <= model.pickles.size())
    return int(n - 1);
  return -1;
}

json::Value ModelSession::overview() const {
  const ModelFile &m = model;
  json::Array info, entries, pickles, templates, findings;
  for (auto &[k, v] : m.info)
    info.push_back(json::Object{{"key", u8(k)}, {"value", u8(v)}});
  for (const ContainerEntry &e : m.entries)
    entries.push_back(json::Object{{"name", u8(e.name)},
                                   {"offset", int64_t(e.offset)},
                                   {"dataOffset", int64_t(e.dataOffset)},
                                   {"size", int64_t(e.size)},
                                   {"compressedSize", int64_t(e.compressedSize)},
                                   {"method", int64_t(e.method)}});
  for (size_t k = 0; k < m.pickles.size(); ++k) {
    const PickleUnit &u = m.pickles[k];
    pickles.push_back(json::Object{
        {"index", int64_t(k)},
        {"name", u8(u.name)},
        {"offsetNote", u8(u.offsetNote)},
        {"begin", int64_t(u.pickle.begin)},
        {"end", int64_t(u.pickle.end)},
        {"protocol", int64_t(std::max(u.pickle.declaredProtocol,
                                      u.pickle.highestProtocol))},
        {"ops", int64_t(u.pickle.ops.size())},
        {"verdict", verdictName(u.report.verdict)},
        {"readByLoader", u.readByLoader},
        {"complete", u.pickle.complete}});
    // Findings in a pickle point at its opcode.
    auto add = [&](const Finding &f) {
      findings.push_back(finding(
          f.offset, f.severity, f.message,
          json::Object{{"kind", "pickle"}, {"unit", int64_t(k)},
                       {"offset", int64_t(f.offset)}}));
    };
    for (const Finding &f : u.pickle.findings)
      add(f);
    for (const Finding &f : u.eval.findings)
      add(f);
    for (const Finding &f : u.report.reasons)
      add(f);
    for (const CalleeReport &c : u.report.callees)
      if (c.verdict != Verdict::Allowed && !c.offsets.empty())
        add({c.offsets.front(),
             c.verdict == Verdict::Dangerous ? Severity::Error
                                             : Severity::Warning,
             formatv("{0} {1}{2}", verdictName(c.verdict), c.name,
                     c.why.empty() ? "" : " (" + c.why + ")")
                 .str()});
  }
  for (const Finding &f : m.findings)
    findings.push_back(finding(
        f.offset, f.severity, f.message,
        m.gguf ? ggufTarget(*m.gguf, f)
               : json::Object{{"kind", "hex"}, {"offset", int64_t(f.offset)}}));
  for (const ModelFile::ChatTemplate &t : m.templates) {
    templates.push_back(json::Object{{"name", u8(t.name)},
                                     {"length", int64_t(t.text.size())},
                                     {"verdict", verdictName(t.lint.verdict)},
                                     {"findings", int64_t(t.lint.findings.size())},
                                     {"known", u8(t.lint.knownAs)}});
    for (const jinja::Diag &d : t.lint.findings)
      findings.push_back(finding(
          0, d.severity,
          formatv("template {0} {1}:{2}: {3}", t.name, d.line, d.col,
                  d.message)
              .str(),
          json::Object{{"kind", "template"}, {"name", u8(t.name)},
                       {"line", int64_t(d.line)}, {"col", int64_t(d.col)}}));
  }
  // Worst first; stable within a severity.
  auto rank = [](const json::Value &v) {
    StringRef s = v.getAsObject()->getString("severity").value_or("");
    return s == "error" ? 0 : s == "warning" ? 1 : 2;
  };
  std::stable_sort(findings.begin(), findings.end(),
                   [&](const json::Value &a, const json::Value &b) {
                     return rank(a) < rank(b);
                   });
  json::Object o{{"name", u8(name())},
                 {"path", u8(filePath)},
                 {"format", u8(m.format)},
                 {"size", int64_t(buffer->getBufferSize())},
                 {"verdict", verdictName(m.verdict)},
                 {"noCode", m.noCode() && m.templates.empty()},
                 {"summary", u8(capture([&](llvm::raw_ostream &os) {
                    printModelSummary(m, os);
                  }))},
                 {"info", std::move(info)},
                 {"entries", std::move(entries)},
                 {"pickles", std::move(pickles)},
                 {"templates", std::move(templates)},
                 {"findings", std::move(findings)}};
  if (m.pickles.size() && (m.format.find("PyTorch") != std::string::npos ||
                           m.format.find("TorchScript") != std::string::npos)) {
    o["weightsOnly"] = m.weightsOnlyLoads;
    o["weightsOnlyReject"] = u8(m.weightsOnlyReject);
  }
  if (m.gguf) {
    const GgufFile &g = *m.gguf;
    o["gguf"] = json::Object{{"version", int64_t(g.version)},
                             {"bigEndian", g.bigEndian},
                             {"tensors", int64_t(g.tensors.size())},
                             {"keys", int64_t(g.kv.size())},
                             {"architecture", u8(g.architecture())},
                             {"alignment", int64_t(g.alignment)},
                             {"dataStart", int64_t(g.dataStart)},
                             {"complete", g.complete}};
  }
  return o;
}

json::Value ModelSession::pickle(size_t unit) const {
  if (unit >= model.pickles.size())
    return nullptr;
  const PickleUnit &u = model.pickles[unit];
  std::string disasm = capture([&](llvm::raw_ostream &os) {
    printDisassembly(u.pickle, &u.eval, os);
  });
  // The file offset each disassembly line starts with (-1: no opcode).
  json::Array offsets;
  for (StringRef rest = disasm; !rest.empty();) {
    auto [line, tail] = rest.split('\n');
    rest = tail;
    uint64_t off;
    StringRef hex = line.take_while(llvm::isHexDigit);
    if (hex.size() >= 8 && !hex.getAsInteger(16, off))
      offsets.push_back(int64_t(off));
    else
      offsets.push_back(-1);
  }
  PrintOptions po;
  std::string python = capture([&](llvm::raw_ostream &os) {
    printPseudoPython(u.eval, os, po);
  });
  std::string calls =
      capture([&](llvm::raw_ostream &os) { printPickleCalls(u, os); });
  json::Array findings;
  auto add = [&](const Finding &f) {
    findings.push_back(json::Object{{"offset", int64_t(f.offset)},
                                    {"severity", sevName(f.severity)},
                                    {"message", u8(f.message)}});
  };
  for (const Finding &f : u.pickle.findings)
    add(f);
  for (const Finding &f : u.eval.findings)
    add(f);
  for (const Finding &f : u.report.reasons)
    add(f);
  json::Array callees;
  for (const CalleeReport &c : u.report.callees) {
    json::Array offs;
    for (uint64_t o : c.offsets)
      offs.push_back(int64_t(o));
    callees.push_back(json::Object{{"name", u8(c.name)},
                                   {"verdict", verdictName(c.verdict)},
                                   {"why", u8(c.why)},
                                   {"calls", int64_t(c.calls)},
                                   {"offsets", std::move(offs)},
                                   {"weightsOnly", c.weightsOnly}});
  }
  return json::Object{{"index", int64_t(unit)},
                      {"name", u8(u.name)},
                      {"offsetNote", u8(u.offsetNote)},
                      {"verdict", verdictName(u.report.verdict)},
                      {"disasm", u8(disasm)},
                      {"offsets", std::move(offsets)},
                      {"python", u8(python)},
                      {"calls", u8(calls)},
                      {"callees", std::move(callees)},
                      {"findings", std::move(findings)}};
}

json::Value ModelSession::ggufMetadata(size_t maxItems,
                                       size_t maxString) const {
  if (!model.gguf)
    return nullptr;
  json::Array arr;
  for (const GgufKV &e : model.gguf->kv) {
    const GgufValue &v = e.value;
    std::string type = ggufTypeName(v.type);
    if (v.type == uint32_t(GgufType::Array))
      type = formatv("[{0} x {1}]", v.count, ggufTypeName(v.elemType)).str();
    arr.push_back(json::Object{{"key", u8(e.key)},
                               {"offset", int64_t(e.offset)},
                               {"valueOffset", int64_t(v.offset)},
                               {"type", type},
                               {"value", u8(ggufValueText(v, maxItems,
                                                          maxString))}});
  }
  return arr;
}

json::Value ModelSession::ggufTensors() const {
  if (!model.gguf)
    return nullptr;
  json::Array arr;
  for (const GgufTensor &t : model.gguf->tensors) {
    json::Array dims;
    for (int64_t d : t.dims)
      dims.push_back(d);
    const GgmlTypeInfo *ti = ggmlType(t.type);
    arr.push_back(json::Object{
        {"name", u8(t.name)},
        {"dims", std::move(dims)},
        {"type", ti ? std::string(ti->name) : formatv("type {0}", t.type).str()},
        {"elements", int64_t(t.elements)},
        {"bytes", t.sizeKnown || t.sizeInferred ? json::Value(int64_t(t.bytes)) : nullptr},
        {"sizeInferred", t.sizeInferred},
        {"offset", int64_t(t.fileOffset)},
        {"infoOffset", int64_t(t.infoOffset)},
        {"bpw", (t.sizeKnown || t.sizeInferred) && t.elements
                    ? json::Value(double(t.bytes) * 8 / double(t.elements))
                    : nullptr}});
  }
  return arr;
}

json::Value ModelSession::ggufText(StringRef view) const {
  if (!model.gguf)
    return nullptr;
  std::string text = capture([&](llvm::raw_ostream &os) {
    if (view == "structure")
      printGgufStructure(*model.gguf, os);
    else
      printGgufTokenizer(*model.gguf, os);
  });
  return json::Object{{"text", u8(text)}};
}

json::Value ModelSession::chatTemplate(StringRef name) const {
  for (const ModelFile::ChatTemplate &t : model.templates) {
    if (!name.empty() && t.name != name)
      continue;
    std::string ast = capture([&](llvm::raw_ostream &os) {
      jinja::dumpTemplate(jinja::parse(t.text), os);
    });
    return json::Object{{"name", u8(t.name)},
                        {"text", u8(t.text)},
                        {"lint", lintJson(t.lint)},
                        {"ast", u8(ast)}};
  }
  return nullptr;
}

json::Value ModelSession::hex(uint64_t offset, uint64_t len) const {
  uint64_t size = buffer->getBufferSize();
  len = std::min<uint64_t>(len, 64 * 1024);
  if (offset > size)
    offset = size;
  len = std::min(len, size - offset);
  return json::Object{
      {"offset", int64_t(offset)},
      {"size", int64_t(size)},
      {"hex", llvm::toHex(bytes().slice(offset, len), /*LowerCase=*/true)}};
}

void ModelSession::openDatabase() {
  std::string dbPath = filePath + ".kraftwerk.db";
  if (sqlite3_open(dbPath.c_str(), &db) != SQLITE_OK) {
    if (db)
      sqlite3_close(db);
    db = nullptr;
    return;
  }
  sqlite3_exec(db,
               "CREATE TABLE IF NOT EXISTS extra(k TEXT PRIMARY KEY, v TEXT "
               "NOT NULL);",
               nullptr, nullptr, nullptr);
}

std::string ModelSession::extra(const std::string &key) const {
  std::lock_guard<std::mutex> g(mu);
  if (!db)
    return "";
  std::string val;
  sqlite3_stmt *st = nullptr;
  if (sqlite3_prepare_v2(db, "SELECT v FROM extra WHERE k=?", -1, &st,
                         nullptr) == SQLITE_OK) {
    sqlite3_bind_text(st, 1, key.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) == SQLITE_ROW)
      if (const char *t =
              reinterpret_cast<const char *>(sqlite3_column_text(st, 0)))
        val = t;
    sqlite3_finalize(st);
  }
  return val;
}

void ModelSession::setExtra(const std::string &key, const std::string &json) {
  std::lock_guard<std::mutex> g(mu);
  if (!db)
    return;
  sqlite3_stmt *st = nullptr;
  if (sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO extra(k, v) VALUES(?, ?)",
                         -1, &st, nullptr) == SQLITE_OK) {
    sqlite3_bind_text(st, 1, key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 2, json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    sqlite3_finalize(st);
  }
}
