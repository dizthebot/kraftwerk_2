#include "kraftwerk/Support/CompilerBuiltins.h"
//===- OssIndex.cpp - Local multi-version OSS function & CVE index --------===//
//
// Kraftwerk™ © 2026 Peter Garba
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/OssIndex.h"

#include "kraftwerk/Service/LiftPipeline.h"
#include "kraftwerk/Service/Prototypes.h"
#include "kraftwerk/Service/Session.h"

#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"
#include "llvm/Support/Program.h"
#include "llvm/Support/SHA256.h"
#include "llvm/Support/raw_ostream.h"

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <map>
#include <set>
#include <sstream>

using namespace llvm;
using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

bool isIdentChar(char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
}

bool isHexStr(StringRef s) {
  if (s.empty())
    return false;
  for (char c : s)
    if (!std::isxdigit(static_cast<unsigned char>(c)))
      return false;
  return true;
}

bool isDecStr(StringRef s) {
  if (s.empty())
    return false;
  for (char c : s)
    if (!std::isdigit(static_cast<unsigned char>(c)))
      return false;
  return true;
}

bool isTrivialConstant(int64_t v) {
  uint64_t u = v < 0 ? static_cast<uint64_t>(-v) : static_cast<uint64_t>(v);
  if (u < 0x100 || u > 0xFFFFFFFFULL)
    return true;
  // Powers of two and (2^k - 1) bitmasks are too common across unrelated code.
  if ((u & (u - 1)) == 0)
    return true;
  if (((u + 1) & u) == 0)
    return true;
  if ((u % 4096) == 0)
    return true;
  return false;
}

uint64_t fnv1a64(StringRef s) {
  uint64_t h = 14695981039346656037ULL;
  for (unsigned char c : s) {
    h ^= c;
    h *= 1099511628211ULL;
  }
  return h;
}

std::vector<int64_t> parseIntCsv(const unsigned char *col) {
  std::vector<int64_t> out;
  if (!col)
    return out;
  StringRef s(reinterpret_cast<const char *>(col));
  while (!s.empty()) {
    auto [head, rest] = s.split(',');
    head = head.trim();
    int64_t v = 0;
    if (!head.empty() && !head.getAsInteger(10, v))
      out.push_back(v);
    s = rest;
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

std::vector<std::string> parseLineList(const unsigned char *col) {
  std::vector<std::string> out;
  if (!col)
    return out;
  StringRef s(reinterpret_cast<const char *>(col));
  while (!s.empty()) {
    auto [head, rest] = s.split('\n');
    if (!head.empty())
      out.push_back(head.str());
    s = rest;
  }
  std::sort(out.begin(), out.end());
  out.erase(std::unique(out.begin(), out.end()), out.end());
  return out;
}

std::string colStr(sqlite3_stmt *st, int idx) {
  const unsigned char *t = sqlite3_column_text(st, idx);
  return t ? std::string(reinterpret_cast<const char *>(t)) : std::string();
}

unsigned popcount64(uint64_t x) {
  return static_cast<unsigned>(__builtin_popcountll(x));
}

double opsSimilarity(unsigned a, unsigned b) {
  if (a == 0 || b == 0)
    return 0.0;
  double lo = std::min(a, b);
  double hi = std::max(a, b);
  return lo / hi;
}

/// Optional HTTP POST to an OpenAI-compatible `/v1/embeddings` endpoint
/// (localhost only by default, or any http/https URL explicitly provided).
std::vector<std::vector<int8_t>>
fetchEmbeddings(StringRef endpoint, StringRef model,
                const std::vector<std::string> &inputs, unsigned expectedDim) {
  std::vector<std::vector<int8_t>> result(inputs.size());
  if (endpoint.empty() || inputs.empty() || expectedDim == 0)
    return result;
  auto curl = sys::findProgramByName("curl");
  if (!curl)
    return result;

  std::string url = endpoint.rtrim('/').str();
  if (!StringRef(url).ends_with("/embeddings"))
    url += "/embeddings";

  constexpr size_t kBatch = 8;
  for (size_t base = 0; base < inputs.size(); base += kBatch) {
    size_t end = std::min(inputs.size(), base + kBatch);
    json::Array arr;
    for (size_t i = base; i < end; ++i)
      arr.push_back(StringRef(inputs[i]).take_front(2800).str());
    json::Object req;
    if (!model.empty())
      req["model"] = model.str();
    req["input"] = std::move(arr);

    std::string body;
    raw_string_ostream bos(body);
    bos << json::Value(std::move(req));
    bos.flush();

    SmallString<128> reqFile, respFile;
    if (sys::fs::createTemporaryFile("kw-emb-req", "json", reqFile) ||
        sys::fs::createTemporaryFile("kw-emb-resp", "json", respFile))
      break;
    {
      std::error_code ec;
      raw_fd_ostream os(reqFile, ec);
      if (ec) {
        sys::fs::remove(reqFile);
        sys::fs::remove(respFile);
        break;
      }
      os << body;
    }

    SmallVector<StringRef> args = {
        *curl, "-sSf", "--max-time", "60",
        "-H", "Content-Type: application/json",
        "--data-binary", "",
        "-o", respFile, url,
    };
    std::string dataArg = "@" + std::string(reqFile);
    args[7] = dataArg;
    int rc = sys::ExecuteAndWait(*curl, args, std::nullopt, {}, 65);
    auto buf = MemoryBuffer::getFile(respFile);
    sys::fs::remove(reqFile);
    sys::fs::remove(respFile);
    if (rc != 0 || !buf)
      break;

    auto parsed = json::parse((*buf)->getBuffer());
    if (!parsed)
      break;
    const json::Object *obj = parsed->getAsObject();
    const json::Array *data = obj ? obj->getArray("data") : nullptr;
    if (!data)
      break;
    for (const json::Value &item : *data) {
      const json::Object *io = item.getAsObject();
      if (!io)
        continue;
      auto idx = io->getInteger("index");
      const json::Array *emb = io->getArray("embedding");
      if (!idx || !emb || emb->size() != expectedDim)
        continue;
      size_t slot = base + static_cast<size_t>(*idx);
      if (slot >= inputs.size())
        continue;
      std::vector<double> vals;
      vals.reserve(expectedDim);
      double normSq = 0.0;
      for (const json::Value &v : *emb) {
        double d = v.getAsNumber().value_or(0.0);
        vals.push_back(d);
        normSq += d * d;
      }
      double invNorm = normSq > 1e-12 ? 1.0 / std::sqrt(normSq) : 0.0;
      std::vector<int8_t> q(expectedDim);
      for (unsigned k = 0; k < expectedDim; ++k) {
        double scaled = std::clamp(vals[k] * invNorm * 127.0, -127.0, 127.0);
        q[k] = static_cast<int8_t>(std::lround(scaled));
      }
      result[slot] = std::move(q);
    }
  }
  return result;
}

} // namespace

//===----------------------------------------------------------------------===//
// Feature extraction (kept 100% in sync with scripts/re-model/build_oss_index.py)
//===----------------------------------------------------------------------===//

std::string service::canonicalizePseudoC(StringRef code) {
  // Drop file header (`// ...`, `#include ...`, `static inline ...` helpers)
  // and the target function's signature line (`... sub_xxxx(...) {`) so
  // `runLift().pseudoC.text` and `kraftwerk-extract`'s `stripped_c` produce
  // identical canonical bodies.
  StringRef body = code;
  size_t pos = 0;
  while (pos < code.size()) {
    size_t nl = code.find('\n', pos);
    size_t end = (nl == StringRef::npos) ? code.size() : nl;
    StringRef line = code.slice(pos, end).trim();
    size_t next = (nl == StringRef::npos) ? code.size() : nl + 1;
    if (!line.empty() && !line.starts_with("//") && !line.starts_with("#") &&
        !line.starts_with("static inline") && line.contains('(') &&
        line.ends_with("{")) {
      body = code.drop_front(next);
      break;
    }
    pos = next;
  }

  std::string out;
  out.reserve(body.size());
  bool prevSpace = true;

  auto emitSpace = [&]() {
    if (!prevSpace && !out.empty()) {
      out.push_back(' ');
      prevSpace = true;
    }
  };
  auto emitStr = [&](StringRef s) {
    out.append(s.data(), s.size());
    prevSpace = false;
  };

  size_t i = 0, n = body.size();
  while (i < n) {
    char c = body[i];
    if (std::isspace(static_cast<unsigned char>(c))) {
      emitSpace();
      ++i;
      continue;
    }
    // Preserve string literals verbatim (high-signal feature).
    if (c == '"') {
      size_t start = i++;
      while (i < n && body[i] != '"') {
        if (body[i] == '\\' && i + 1 < n)
          ++i;
        ++i;
      }
      if (i < n)
        ++i;
      emitStr(body.slice(start, i));
      continue;
    }
    // Line comments.
    if (c == '/' && i + 1 < n && body[i + 1] == '/') {
      while (i < n && body[i] != '\n')
        ++i;
      emitSpace();
      continue;
    }
    // Hex numeric literal: mask likely addresses (>= 5 hex digits).
    if (c == '0' && i + 2 < n && (body[i + 1] == 'x' || body[i + 1] == 'X') &&
        std::isxdigit(static_cast<unsigned char>(body[i + 2]))) {
      size_t start = i;
      i += 2;
      while (i < n && std::isxdigit(static_cast<unsigned char>(body[i])))
        ++i;
      StringRef tok = body.slice(start, i);
      if (tok.size() >= 7) // 0x + >=5 hex digits (matches dat_<hex> on stripped binaries)
        emitStr("DAT");
      else
        emitStr(tok);
      continue;
    }
    // Identifier: normalize stripped addresses and auto-named temporaries.
    if (std::isalpha(static_cast<unsigned char>(c)) || c == '_') {
      size_t start = i++;
      while (i < n && isIdentChar(body[i]))
        ++i;
      StringRef tok = body.slice(start, i);
      if ((tok.starts_with("sub_") || tok.starts_with("fn_")) &&
          isHexStr(tok.drop_front(tok.starts_with("sub_") ? 4 : 3))) {
        emitStr("SUB");
      } else if (tok.starts_with("dat_") && isHexStr(tok.drop_front(4))) {
        emitStr("DAT");
      } else if (tok.starts_with("loc_") && isHexStr(tok.drop_front(4))) {
        emitStr("LOC");
      } else if (tok.starts_with("local_") && isHexStr(tok.drop_front(6))) {
        emitStr("LOCAL");
      } else if (tok.starts_with("buf_") && isHexStr(tok.drop_front(4))) {
        emitStr("BUF");
      } else if (tok.starts_with("arg_") && isHexStr(tok.drop_front(4))) {
        emitStr("ARG");
      } else if (tok.starts_with("ret_") && isDecStr(tok.drop_front(4))) {
        emitStr("RET");
      } else if (tok.size() >= 2 && tok[0] == 't' && isDecStr(tok.drop_front(1))) {
        emitStr("T");
      } else {
        emitStr(tok);
      }
      continue;
    }
    out.push_back(c);
    prevSpace = false;
    ++i;
  }
  while (!out.empty() && out.back() == ' ')
    out.pop_back();
  return out;
}

std::string service::shortSha256Hex(StringRef text) {
  auto digest = SHA256::hash(arrayRefFromStringRef(text));
  static const char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(16);
  for (int i = 0; i < 8; ++i) {
    out.push_back(kHex[(digest[i] >> 4) & 0xF]);
    out.push_back(kHex[digest[i] & 0xF]);
  }
  return out;
}

uint64_t service::simhash64(StringRef normC) {
  // Split into whitespace/punctuation tokens and hash 3-token shingles.
  std::vector<StringRef> toks;
  size_t i = 0, n = normC.size();
  while (i < n) {
    char c = normC[i];
    if (std::isspace(static_cast<unsigned char>(c))) {
      ++i;
      continue;
    }
    if (isIdentChar(c)) {
      size_t s = i++;
      while (i < n && isIdentChar(normC[i]))
        ++i;
      toks.push_back(normC.slice(s, i));
    } else {
      toks.push_back(normC.slice(i, i + 1));
      ++i;
    }
  }
  if (toks.empty())
    return 0;

  std::array<int, 64> acc{};
  auto addHash = [&](uint64_t h) {
    for (int b = 0; b < 64; ++b)
      acc[b] += ((h >> b) & 1ULL) ? 1 : -1;
  };

  if (toks.size() < 3) {
    for (StringRef t : toks)
      addHash(fnv1a64(t));
  } else {
    std::string sh;
    for (size_t k = 0; k + 2 < toks.size(); ++k) {
      sh.clear();
      sh.append(toks[k].data(), toks[k].size());
      sh.push_back('\x1f');
      sh.append(toks[k + 1].data(), toks[k + 1].size());
      sh.push_back('\x1f');
      sh.append(toks[k + 2].data(), toks[k + 2].size());
      addHash(fnv1a64(sh));
    }
  }

  uint64_t fp = 0;
  for (int b = 0; b < 64; ++b)
    if (acc[b] > 0)
      fp |= (1ULL << b);
  return fp;
}

std::vector<int64_t> service::extractRareConstants(StringRef code) {
  std::set<int64_t> found;
  size_t i = 0, n = code.size();
  while (i < n) {
    char c = code[i];
    if (c == '"') {
      ++i;
      while (i < n && code[i] != '"') {
        if (code[i] == '\\' && i + 1 < n)
          ++i;
        ++i;
      }
      if (i < n)
        ++i;
      continue;
    }
    if (c == '/' && i + 1 < n && code[i + 1] == '/') {
      while (i < n && code[i] != '\n')
        ++i;
      continue;
    }
    // Skip identifiers so "sub_401000" or "t1024" doesn't yield constants.
    if (std::isalpha(static_cast<unsigned char>(c)) || c == '_') {
      while (i < n && isIdentChar(code[i]))
        ++i;
      continue;
    }
    if (std::isdigit(static_cast<unsigned char>(c))) {
      size_t start = i;
      int base = 10;
      if (c == '0' && i + 2 < n && (code[i + 1] == 'x' || code[i + 1] == 'X') &&
          std::isxdigit(static_cast<unsigned char>(code[i + 2]))) {
        base = 16;
        i += 2;
        while (i < n && std::isxdigit(static_cast<unsigned char>(code[i])))
          ++i;
      } else {
        while (i < n && std::isdigit(static_cast<unsigned char>(code[i])))
          ++i;
      }
      StringRef num = code.slice(start, i);
      // Consume optional integer suffixes (u, ul, ull, l, ll).
      while (i < n && (code[i] == 'u' || code[i] == 'U' || code[i] == 'l' || code[i] == 'L'))
        ++i;
      uint64_t uv = 0;
      if (!num.getAsInteger(base == 16 ? 0 : 10, uv) && uv <= 0xFFFFFFFFULL) {
        int64_t sv = static_cast<int64_t>(uv);
        if (!isTrivialConstant(sv))
          found.insert(sv);
      }
      continue;
    }
    ++i;
  }
  std::vector<int64_t> out(found.begin(), found.end());
  if (out.size() > 64)
    out.resize(64);
  return out;
}

std::vector<std::string> service::extractStringLiterals(StringRef code) {
  std::set<std::string> found;
  size_t i = 0, n = code.size();
  while (i < n) {
    if (code[i] == '/' && i + 1 < n && code[i + 1] == '/') {
      while (i < n && code[i] != '\n')
        ++i;
      continue;
    }
    if (code[i] != '"') {
      ++i;
      continue;
    }
    ++i;
    std::string lit;
    while (i < n && code[i] != '"') {
      if (code[i] == '\\' && i + 1 < n) {
        lit.push_back(code[i]);
        lit.push_back(code[i + 1]);
        i += 2;
      } else {
        lit.push_back(code[i++]);
      }
    }
    if (i < n)
      ++i;
    if (lit.size() >= 5 && lit.size() <= 160)
      found.insert(std::move(lit));
  }
  std::vector<std::string> out(found.begin(), found.end());
  if (out.size() > 32)
    out.resize(32);
  return out;
}

std::string service::resolveOssIndexPath(StringRef explicitPath) {
  if (!explicitPath.empty())
    return explicitPath.str();
  if (const char *env = std::getenv("KRAFTWERK_OSS_INDEX"); env && *env)
    return std::string(env);
  if (const char *home = std::getenv("HOME"); home && *home) {
    SmallString<256> p(home);
    sys::path::append(p, ".cache", "kraftwerk", "oss-index.db");
    if (sys::fs::exists(p))
      return std::string(p);
  }
  return {};
}

//===----------------------------------------------------------------------===//
// OssIndex loading & querying
//===----------------------------------------------------------------------===//

OssIndex::~OssIndex() {
  if (db_)
    sqlite3_close(db_);
}

Expected<std::unique_ptr<OssIndex>> OssIndex::open(StringRef dbPath) {
  if (dbPath.empty() || !sys::fs::exists(dbPath))
    return createStringError("OSS index not found: " + dbPath.str());

  auto idx = std::make_unique<OssIndex>();
  int rc = sqlite3_open_v2(dbPath.str().c_str(), &idx->db_,
                           SQLITE_OPEN_READONLY, nullptr);
  if (rc != SQLITE_OK) {
    std::string msg = idx->db_ ? sqlite3_errmsg(idx->db_) : "sqlite3_open failed";
    return createStringError("opening OSS index '" + dbPath.str() + "': " + msg);
  }

  sqlite3_stmt *st = nullptr;
  // 1. Metadata
  if (sqlite3_prepare_v2(idx->db_, "SELECT key, value FROM meta", -1, &st, nullptr) == SQLITE_OK) {
    while (sqlite3_step(st) == SQLITE_ROW) {
      std::string k = colStr(st, 0);
      std::string v = colStr(st, 1);
      if (k == "embedding_dim") {
        unsigned d = 0;
        if (!StringRef(v).getAsInteger(10, d))
          idx->embDim_ = d;
      } else if (k == "embedding_model") {
        idx->embModel_ = v;
      }
    }
    sqlite3_finalize(st);
  }

  // 2. Projects
  if (sqlite3_prepare_v2(idx->db_, "SELECT id, name FROM projects ORDER BY id", -1, &st, nullptr) == SQLITE_OK) {
    while (sqlite3_step(st) == SQLITE_ROW) {
      Project p;
      p.id = sqlite3_column_int64(st, 0);
      p.name = colStr(st, 1);
      p.lowerName = StringRef(p.name).lower();
      idx->projectIdx_[p.id] = idx->projects_.size();
      idx->projects_.push_back(std::move(p));
    }
    sqlite3_finalize(st);
  }

  // 3. Versions
  if (sqlite3_prepare_v2(idx->db_, "SELECT id, project_id, version, ord FROM versions ORDER BY project_id, ord", -1, &st, nullptr) == SQLITE_OK) {
    while (sqlite3_step(st) == SQLITE_ROW) {
      Version v;
      v.id = sqlite3_column_int64(st, 0);
      v.projectId = sqlite3_column_int64(st, 1);
      v.version = colStr(st, 2);
      v.ord = sqlite3_column_int(st, 3);
      if (auto it = idx->projectIdx_.find(v.projectId); it != idx->projectIdx_.end())
        idx->projects_[it->second].versionIds.push_back(v.id);
      idx->versions_[v.id] = std::move(v);
    }
    sqlite3_finalize(st);
  }

  // 4. Signatures
  const char *sigSql =
      "SELECT id, project_id, func_name, version_ids, all_version_ids, "
      "norm_c_hash, norm_ir_hash, norm_c_simhash, ir_ops, n_lines, "
      "consts, strings, embedding FROM signatures";
  if (sqlite3_prepare_v2(idx->db_, sigSql, -1, &st, nullptr) != SQLITE_OK) {
    return createStringError("invalid OSS index schema in '" + dbPath.str() +
                             "': " + sqlite3_errmsg(idx->db_));
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    Signature s;
    s.id = sqlite3_column_int64(st, 0);
    s.projectId = sqlite3_column_int64(st, 1);
    s.funcName = colStr(st, 2);
    s.versionIds = parseIntCsv(sqlite3_column_text(st, 3));
    s.allVersionIds = parseIntCsv(sqlite3_column_text(st, 4));
    s.normCHash = colStr(st, 5);
    s.normIrHash = colStr(st, 6);
    s.normCSimHash = static_cast<uint64_t>(sqlite3_column_int64(st, 7));
    s.irOps = static_cast<unsigned>(std::max(0, sqlite3_column_int(st, 8)));
    s.nLines = static_cast<unsigned>(std::max(0, sqlite3_column_int(st, 9)));
    s.consts = parseIntCsv(sqlite3_column_text(st, 10));
    s.strings = parseLineList(sqlite3_column_text(st, 11));
    const void *blob = sqlite3_column_blob(st, 12);
    int blobLen = sqlite3_column_bytes(st, 12);
    if (blob && idx->embDim_ > 0 && blobLen == static_cast<int>(idx->embDim_)) {
      const auto *p = static_cast<const int8_t *>(blob);
      s.embedding.assign(p, p + blobLen);
    }

    size_t slot = idx->sigs_.size();
    if (!s.normCHash.empty())
      idx->byCHash_[s.normCHash].push_back(slot);
    for (int64_t c : s.consts)
      idx->byConst_[c].push_back(slot);
    for (const std::string &str : s.strings)
      idx->byString_[str].push_back(slot);
    idx->byFuncName_[s.funcName].push_back(slot);
    idx->sigs_.push_back(std::move(s));
  }
  sqlite3_finalize(st);

  return idx;
}

bool OssIndex::projectMatchesFilter(int64_t projectId,
                                    const std::set<std::string> &filter) const {
  if (filter.empty())
    return true;
  auto it = projectIdx_.find(projectId);
  if (it == projectIdx_.end())
    return false;
  const std::string &low = projects_[it->second].lowerName;
  for (const std::string &f : filter) {
    if (low == f || StringRef(low).contains(f) || StringRef(f).contains(low))
      return true;
  }
  return false;
}

std::vector<std::string>
OssIndex::versionNamesFor(const std::vector<int64_t> &ids) const {
  std::vector<std::pair<int, std::string>> ordered;
  ordered.reserve(ids.size());
  for (int64_t id : ids) {
    if (auto it = versions_.find(id); it != versions_.end())
      ordered.push_back({it->second.ord, it->second.version});
  }
  std::sort(ordered.begin(), ordered.end());
  std::vector<std::string> out;
  out.reserve(ordered.size());
  for (auto &[_, v] : ordered)
    out.push_back(std::move(v));
  return out;
}

OssIndex::QueryFeatures OssIndex::extractFeatures(Session &session,
                                                  uint64_t addr) const {
  QueryFeatures q;
  q.addr = addr;
  if (!session.image())
    return q;

  LiftRequest req;
  req.addr = addr;
  req.name = "sub_" + utohexstr(addr, true);
  req.abi = session.defaultAbi();
  req.optimize = true;
  req.resolve = true;
  req.wantLLVM = false;
  req.wantLLVMOpt = true; // PseudoC is generated from optimized LLVM IR
  req.wantAsm = false;
  req.returnRax = !req.abi.empty();
  // Keep internal callees/globals masked identically to kraftwerk-extract
  // (preserving imports & string literals).
  req.nameOf = [&session](uint64_t t) -> std::string {
    if (session.image()->importAt(t))
      return "";
    if (session.functionContaining(t) == t)
      return "sub_" + utohexstr(t, true);
    return "dat_" + utohexstr(t, true);
  };

  LiftResult lr = runLift(*session.image(), req);
  if (!lr.ok || lr.pseudoC.text.empty())
    return q;

  q.irOps = lr.ops;
  q.nLines = static_cast<unsigned>(
      std::count(lr.pseudoC.text.begin(), lr.pseudoC.text.end(), '\n') + 1);
  q.normC = canonicalizePseudoC(lr.pseudoC.text);
  q.normCHash = shortSha256Hex(q.normC);
  q.normCSimHash = simhash64(q.normC);
  q.consts = extractRareConstants(lr.pseudoC.text);
  q.strings = extractStringLiterals(lr.pseudoC.text);
  return q;
}

double OssIndex::scoreSignature(const QueryFeatures &q, const Signature &sig,
                                std::string &methodOut) const {
  // 1. Exact canonical pseudo-C hash match.
  if (!q.normCHash.empty() && q.normCHash == sig.normCHash) {
    methodOut = "exact-hash";
    if (q.irOps >= 18)
      return 0.98;
    if (q.irOps >= 10)
      return 0.92;
    return 0.84;
  }

  double best = 0.0;
  methodOut.clear();

  // 2. Semantic embedding cosine similarity (Model B, when available).
  if (embDim_ > 0 && q.embedding.size() == embDim_ &&
      sig.embedding.size() == embDim_) {
    int32_t dot = 0;
    for (unsigned i = 0; i < embDim_; ++i)
      dot += static_cast<int32_t>(q.embedding[i]) *
             static_cast<int32_t>(sig.embedding[i]);
    double cosSim = std::clamp(static_cast<double>(dot) / (127.0 * 127.0), 0.0, 0.97);
    if (cosSim > best) {
      best = cosSim;
      methodOut = "embedding";
    }
  }

  // 3. Structural SimHash + rare constants + string literals + op-count proximity.
  double opSim = opsSimilarity(q.irOps, sig.irOps);
  if (opSim >= 0.40) {
    // Count shared strings.
    unsigned sharedStrings = 0;
    for (const std::string &s : q.strings)
      if (std::binary_search(sig.strings.begin(), sig.strings.end(), s))
        ++sharedStrings;

    // Count shared rare constants (allowing +-1 for compiler comparison rewrites).
    unsigned sharedConsts = 0;
    for (int64_t c : q.consts) {
      auto it = std::lower_bound(sig.consts.begin(), sig.consts.end(), c - 1);
      if (it != sig.consts.end() && *it <= c + 1)
        ++sharedConsts;
    }
    sharedConsts = static_cast<unsigned>(
        std::min<size_t>(sharedConsts, std::min(q.consts.size(), sig.consts.size())));

    // 64-bit SimHash similarity over 3-token pseudo-C shingles.
    double simHashSim = 0.0;
    if (q.normCSimHash != 0 && sig.normCSimHash != 0) {
      unsigned ham = popcount64(q.normCSimHash ^ sig.normCSimHash);
      simHashSim = 1.0 - static_cast<double>(ham) / 64.0;
    }

    double structScore = 0.0;
    std::string structMethod;
    if (sharedStrings > 0) {
      double strJac = static_cast<double>(sharedStrings) /
                      static_cast<double>(std::max<size_t>(
                          1, q.strings.size() + sig.strings.size() - sharedStrings));
      structScore = 0.45 * std::min(1.0, strJac) + 0.35 * simHashSim + 0.20 * opSim;
      if (sharedConsts > 0)
        structScore += 0.06;
      structScore = std::min(0.94, structScore);
      structMethod = "const-string";
    } else if (sharedConsts >= 2) {
      double cJac = static_cast<double>(sharedConsts) /
                    static_cast<double>(std::max<size_t>(
                        1, q.consts.size() + sig.consts.size() - sharedConsts));
      structScore = std::min(0.93, 0.45 * std::min(1.0, cJac) + 0.35 * simHashSim + 0.20 * opSim);
      structMethod = "const-string";
    } else if (simHashSim >= 0.84 && opSim >= 0.65 && q.irOps >= 10) {
      // Catches stringless, constant-less functions that differ by a 1-line CVE patch.
      structScore = 0.72 * simHashSim + 0.28 * opSim;
      if (sharedConsts == 1)
        structScore += 0.06;
      structScore = std::min(0.92, structScore);
      structMethod = "simhash";
    }

    if (structScore > best) {
      best = structScore;
      methodOut = structMethod;
    }
  }

  return best;
}

OssBinaryReport OssIndex::matchBinary(Session &session,
                                      const OssMatchOptions &opts,
                                      const std::atomic<bool> *cancel) const {
  OssBinaryReport report;
  if (sigs_.empty())
    return report;

  // Gather non-trivial binary functions.
  std::vector<FunctionInfo> funcs = session.functions();
  std::vector<uint64_t> toScan;
  toScan.reserve(funcs.size());
  for (const FunctionInfo &fi : funcs) {
    if (fi.instructions < opts.minInstructions)
      continue;
    toScan.push_back(fi.addr);
    if (opts.maxFunctions > 0 && toScan.size() >= opts.maxFunctions)
      break;
  }

  std::vector<QueryFeatures> queries;
  queries.reserve(toScan.size());
  for (uint64_t addr : toScan) {
    if (cancel && cancel->load())
      break;
    QueryFeatures q = extractFeatures(session, addr);
    if (q.normC.empty())
      continue;
    queries.push_back(std::move(q));
  }
  report.scannedFunctions = static_cast<unsigned>(queries.size());

  // Optional Model B batch embedding.
  if (!opts.embeddingEndpoint.empty() && embDim_ > 0 && !queries.empty()) {
    std::vector<std::string> texts;
    texts.reserve(queries.size());
    for (const auto &q : queries)
      texts.push_back(q.normC);
    auto embs = fetchEmbeddings(opts.embeddingEndpoint, opts.embeddingModel,
                                texts, embDim_);
    for (size_t i = 0; i < queries.size() && i < embs.size(); ++i)
      queries[i].embedding = std::move(embs[i]);
  }

  // Match each query function against candidate index signatures.
  for (const QueryFeatures &q : queries) {
    if (cancel && cancel->load())
      break;

    // Candidate shortlist: exact hash + rare constants + strings; if embeddings
    // are active or no inverted-index candidate hits, also scan project-filtered sigs.
    std::vector<size_t> candIdx;
    auto addCands = [&](const std::vector<size_t> &v) {
      if (v.size() <= 256)
        candIdx.insert(candIdx.end(), v.begin(), v.end());
    };
    if (auto it = byCHash_.find(q.normCHash); it != byCHash_.end())
      addCands(it->second);
    for (const std::string &s : q.strings)
      if (auto it = byString_.find(s); it != byString_.end())
        addCands(it->second);
    for (int64_t c : q.consts)
      if (auto it = byConst_.find(c); it != byConst_.end())
        addCands(it->second);

    bool fullScan = !q.embedding.empty() || (candIdx.empty() && sigs_.size() <= 4000);
    if (!fullScan) {
      std::sort(candIdx.begin(), candIdx.end());
      candIdx.erase(std::unique(candIdx.begin(), candIdx.end()), candIdx.end());
    }

    double bestScore = 0.0;
    size_t bestIdx = sigs_.size();
    std::string bestMethod;

    auto evalIdx = [&](size_t idx) {
      const Signature &sig = sigs_[idx];
      if (!projectMatchesFilter(sig.projectId, opts.projectFilter))
        return;
      std::string method;
      double sc = scoreSignature(q, sig, method);
      if (sc > bestScore) {
        bestScore = sc;
        bestIdx = idx;
        bestMethod = std::move(method);
      }
    };

    if (fullScan) {
      for (size_t idx = 0; idx < sigs_.size(); ++idx)
        evalIdx(idx);
    } else {
      for (size_t idx : candIdx)
        evalIdx(idx);
    }

    if (bestIdx < sigs_.size() && bestScore >= opts.minScore) {
      const Signature &sig = sigs_[bestIdx];
      auto pit = projectIdx_.find(sig.projectId);
      if (pit == projectIdx_.end())
        continue;
      const Project &proj = projects_[pit->second];

      OssFunctionMatch m;
      m.addr = q.addr;
      m.project = proj.name;
      m.funcName = sig.funcName;
      m.versions = versionNamesFor(sig.versionIds);
      m.discriminating = !sig.allVersionIds.empty() &&
                         sig.versionIds.size() < sig.allVersionIds.size();
      m.score = bestScore;
      m.method = bestMethod;
      report.functions.push_back(std::move(m));
    }
  }

  // Aggregate per-project version likelihoods across matched functions.
  struct ProjAgg {
    std::map<int64_t, double> verVotes;
    unsigned matchedFuncs = 0;
    unsigned discFuncs = 0;
    double scoreSum = 0.0;
  };
  std::map<int64_t, ProjAgg> agg;
  std::map<std::string, int64_t> nameToProjId;
  for (const Project &p : projects_)
    nameToProjId[p.name] = p.id;

  // Map (projectId, versionStr) -> versionId for clean aggregation.
  std::map<std::pair<int64_t, std::string>, int64_t> verLookup;
  for (const auto &[vid, v] : versions_)
    verLookup[{v.projectId, v.version}] = vid;

  for (const OssFunctionMatch &fm : report.functions) {
    auto it = nameToProjId.find(fm.project);
    if (it == nameToProjId.end())
      continue;
    int64_t pid = it->second;
    ProjAgg &pa = agg[pid];
    ++pa.matchedFuncs;
    pa.scoreSum += fm.score;
    double weight = fm.score * (fm.discriminating ? 3.0 : 1.0);
    if (fm.discriminating)
      ++pa.discFuncs;
    for (const std::string &vs : fm.versions) {
      if (auto vit = verLookup.find({pid, vs}); vit != verLookup.end())
        pa.verVotes[vit->second] += weight;
    }
  }

  for (const auto &[pid, pa] : agg) {
    auto pit = projectIdx_.find(pid);
    if (pit == projectIdx_.end())
      continue;
    const Project &proj = projects_[pit->second];

    OssLibraryMatch lm;
    lm.project = proj.name;
    lm.matchedFunctions = pa.matchedFuncs;
    lm.discriminatingFunctions = pa.discFuncs;

    // Rank versions by vote weight.
    double maxVote = 0.0;
    for (const auto &[vid, w] : pa.verVotes)
      maxVote = std::max(maxVote, w);

    std::vector<std::pair<int, std::string>> winners;
    for (const auto &[vid, w] : pa.verVotes) {
      if (maxVote > 0.0 && w >= maxVote * 0.97) {
        if (auto vit = versions_.find(vid); vit != versions_.end())
          winners.push_back({vit->second.ord, vit->second.version});
      }
    }
    std::sort(winners.begin(), winners.end());
    for (const auto &[_, v] : winners)
      lm.topVersions.push_back(v);
    if (!lm.topVersions.empty()) {
      lm.bestVersion = lm.topVersions.front();
      if (lm.topVersions.size() == 1)
        lm.versionRange = lm.topVersions.front();
      else
        lm.versionRange = lm.topVersions.front() + ".." + lm.topVersions.back();
    }

    double avgScore = pa.scoreSum / std::max(1u, pa.matchedFuncs);
    double countFactor = std::min(1.0, static_cast<double>(pa.matchedFuncs) / 8.0);
    lm.confidence = std::clamp(avgScore * (0.55 + 0.45 * countFactor), 0.0, 0.99);
    report.libraries.push_back(std::move(lm));
  }

  std::sort(report.libraries.begin(), report.libraries.end(),
            [](const OssLibraryMatch &a, const OssLibraryMatch &b) {
              if (a.matchedFunctions != b.matchedFunctions)
                return a.matchedFunctions > b.matchedFunctions;
              return a.confidence > b.confidence;
            });
  // Prune low-confidence 1-2 function fuzzy noise when a dominant library matched.
  if (!report.libraries.empty() && report.libraries.front().matchedFunctions >= 10) {
    report.libraries.erase(
        std::remove_if(report.libraries.begin() + 1, report.libraries.end(),
                       [](const OssLibraryMatch &lm) {
                         return lm.matchedFunctions <= 2 && lm.confidence < 0.70;
                       }),
        report.libraries.end());
  }
  std::sort(report.functions.begin(), report.functions.end(),
            [](const OssFunctionMatch &a, const OssFunctionMatch &b) {
              return a.score > b.score;
            });

  // Out-of-distribution guard: a real statically-linked library shows up as
  // one dominant cluster of matched functions. When instead several unrelated
  // projects each match only a handful, the matches are almost certainly
  // fuzzy noise against an image the index never saw (e.g. a hypervisor
  // "matching" curl, sqlite and libpng at once). Flag that so a caller does
  // not silently stamp dozens of bogus names.
  unsigned clustered = 0, strong = 0;
  for (const OssLibraryMatch &lm : report.libraries) {
    if (lm.matchedFunctions >= 8)
      ++clustered;
    if (lm.matchedFunctions >= 8 && lm.confidence >= 0.80)
      ++strong;
  }
  if (strong == 0 && report.libraries.size() >= 3) {
    report.outOfDistribution = true;
    report.qualityNote =
        formatv("{0} projects matched but none forms a cluster (>=8 functions "
                "at high confidence); the matches are likely noise against an "
                "image the index does not cover. Names were not applied; pass "
                "force to override.",
                report.libraries.size());
  } else if (clustered == 0 && !report.functions.empty() &&
             report.functions.front().score < 0.95) {
    report.outOfDistribution = true;
    report.qualityNote =
        "no library formed a cluster of matched functions; treat individual "
        "matches as weak hints, not identifications.";
  }

  return report;
}

OssApplyResult OssIndex::applyNames(Session &session,
                                    const OssBinaryReport &report, bool force) {
  OssApplyResult r;
  if (report.outOfDistribution && !force) {
    r.refused = true;
    r.reason = report.qualityNote;
    return r;
  }
  // The library's own prototypes, so a recognised function shows typed args
  // (e.g. EVP_DecryptUpdate(ctx, out, *outl, in, inl)) instead of raw words.
  const PrototypeDB &db = PrototypeDB::forLibrary(session.typeLibraryName());
  for (const OssFunctionMatch &fm : report.functions) {
    if (fm.score < 0.85)
      continue;
    if (!llvm::StringRef(session.displayName(fm.addr)).starts_with("sub_"))
      continue;
    session.setName(fm.addr, fm.funcName);
    r.addrs.push_back(fm.addr);
    ++r.renamed;
    // Attach the prototype when the type library knows the name. applyType
    // re-sets the same name and types the parameters; a decl the type context
    // cannot parse is skipped (the rename still stands).
    if (auto p = db.function(fm.funcName)) {
      std::string key = "func:" + llvm::utohexstr(fm.addr, true);
      if (session.applyType(key, p->text(), "").empty())
        ++r.typed;
    }
  }
  session.tagAutoNames(r.addrs, "oss_identify");
  return r;
}

std::vector<OssFunctionMatch> OssIndex::findFunctionCandidates(
    Session &session, const std::set<std::string> &projectFilter,
    StringRef funcName, unsigned maxCandidates,
    const std::atomic<bool> *cancel, StringRef embeddingEndpoint,
    StringRef embeddingModel) const {
  std::vector<OssFunctionMatch> out;
  if (funcName.empty() || sigs_.empty())
    return out;

  // Gather all indexed signatures for `funcName` (optionally filtered by project).
  auto it = byFuncName_.find(funcName.str());
  if (it == byFuncName_.end())
    return out;
  std::vector<size_t> targetSigs;
  for (size_t idx : it->second)
    if (projectMatchesFilter(sigs_[idx].projectId, projectFilter))
      targetSigs.push_back(idx);
  // Fall back to unfiltered exact function name if project naming differed
  // (e.g. OSV ecosystem alias vs upstream repo name).
  if (targetSigs.empty())
    targetSigs = it->second;
  if (targetSigs.empty())
    return out;

  // Determine op-count band to avoid lifting wildly mismatched functions.
  unsigned minTargetOps = UINT32_MAX, maxTargetOps = 0;
  for (size_t idx : targetSigs) {
    minTargetOps = std::min(minTargetOps, sigs_[idx].irOps);
    maxTargetOps = std::max(maxTargetOps, sigs_[idx].irOps);
  }

  // Lift candidate binary functions.
  std::vector<FunctionInfo> funcs = session.functions();
  std::vector<QueryFeatures> queries;
  queries.reserve(std::min<size_t>(funcs.size(), 1500));
  for (const FunctionInfo &fi : funcs) {
    if (cancel && cancel->load())
      break;
    if (fi.instructions < 5)
      continue;
    if (queries.size() >= 1500)
      break;
    QueryFeatures q = extractFeatures(session, fi.addr);
    if (q.normC.empty())
      continue;
    // Loose op-count prefilter (4x window) for speed.
    if (minTargetOps > 0 && q.irOps * 4 < minTargetOps)
      continue;
    if (maxTargetOps > 0 && q.irOps > maxTargetOps * 4 + 20)
      continue;
    queries.push_back(std::move(q));
  }

  if (!embeddingEndpoint.empty() && embDim_ > 0 && !queries.empty()) {
    std::vector<std::string> texts;
    texts.reserve(queries.size());
    for (const auto &q : queries)
      texts.push_back(q.normC);
    auto embs = fetchEmbeddings(embeddingEndpoint, embeddingModel, texts, embDim_);
    for (size_t i = 0; i < queries.size() && i < embs.size(); ++i)
      queries[i].embedding = std::move(embs[i]);
  }

  for (const QueryFeatures &q : queries) {
    double bestScore = 0.0;
    size_t bestSig = sigs_.size();
    std::string bestMethod;
    for (size_t idx : targetSigs) {
      std::string method;
      double sc = scoreSignature(q, sigs_[idx], method);
      // Even when constants/strings are absent (tiny patched function), allow
      // high SimHash + close op-count match specifically during targeted CVE lookup.
      if (sc < 0.65 && q.normCSimHash != 0 && sigs_[idx].normCSimHash != 0) {
        double opSim = opsSimilarity(q.irOps, sigs_[idx].irOps);
        double shSim = 1.0 - static_cast<double>(
                                 popcount64(q.normCSimHash ^ sigs_[idx].normCSimHash)) /
                                 64.0;
        double targeted = 0.68 * shSim + 0.32 * opSim;
        if (shSim >= 0.78 && opSim >= 0.55 && targeted > sc) {
          sc = targeted;
          method = "simhash";
        }
      }
      if (sc > bestScore) {
        bestScore = sc;
        bestSig = idx;
        bestMethod = std::move(method);
      }
    }
    if (bestSig < sigs_.size() && bestScore >= 0.68) {
      const Signature &sig = sigs_[bestSig];
      auto pit = projectIdx_.find(sig.projectId);
      OssFunctionMatch m;
      m.addr = q.addr;
      m.project = pit != projectIdx_.end() ? projects_[pit->second].name : "";
      m.funcName = sig.funcName;
      m.versions = versionNamesFor(sig.versionIds);
      m.discriminating = !sig.allVersionIds.empty() &&
                         sig.versionIds.size() < sig.allVersionIds.size();
      m.score = bestScore;
      m.method = bestMethod;
      out.push_back(std::move(m));
    }
  }

  std::sort(out.begin(), out.end(),
            [](const OssFunctionMatch &a, const OssFunctionMatch &b) {
              return a.score > b.score;
            });
  if (out.size() > maxCandidates)
    out.resize(maxCandidates);
  return out;
}

std::string OssIndex::formatReport(const OssBinaryReport &report,
                                   json::Object *out) {
  std::string text;
  raw_string_ostream os(text);
  auto hex = [](uint64_t v) { return "0x" + utohexstr(v, true); };

  os << "OSS library identification (scanned " << report.scannedFunctions
     << " functions, " << report.functions.size() << " matched):\n";
  if (report.outOfDistribution)
    os << "  WARNING: " << report.qualityNote << "\n";
  json::Array jLibs;
  if (report.libraries.empty()) {
    os << "  no indexed OSS libraries matched\n";
  } else {
    for (const OssLibraryMatch &lm : report.libraries) {
      os << "  " << lm.project;
      if (!lm.versionRange.empty())
        os << " " << lm.versionRange;
      os << formatv("  (confidence {0:F2}, {1} functions", lm.confidence,
                    lm.matchedFunctions);
      if (lm.discriminatingFunctions > 0)
        os << ", " << lm.discriminatingFunctions << " version-discriminating";
      os << ")\n";
      json::Array jVers;
      for (const std::string &v : lm.topVersions)
        jVers.push_back(v);
      jLibs.push_back(json::Object{
          {"project", lm.project},
          {"best_version", lm.bestVersion},
          {"version_range", lm.versionRange},
          {"top_versions", std::move(jVers)},
          {"matched_functions", int64_t(lm.matchedFunctions)},
          {"discriminating_functions", int64_t(lm.discriminatingFunctions)},
          {"confidence", lm.confidence},
      });
    }
  }

  json::Array jFuncs;
  if (!report.functions.empty()) {
    os << "\nmatched functions:\n";
    unsigned shown = 0;
    for (const OssFunctionMatch &fm : report.functions) {
      if (shown++ < 40) {
        os << "  " << hex(fm.addr) << "  " << fm.project << "::" << fm.funcName
           << formatv("  (score {0:F2}, {1}", fm.score, fm.method);
        if (!fm.versions.empty())
          os << ", versions: " << join(fm.versions, ",");
        os << ")\n";
      }
      json::Array jVers;
      for (const std::string &v : fm.versions)
        jVers.push_back(v);
      jFuncs.push_back(json::Object{
          {"addr", hex(fm.addr)},
          {"project", fm.project},
          {"name", fm.funcName},
          {"versions", std::move(jVers)},
          {"discriminating", fm.discriminating},
          {"score", fm.score},
          {"method", fm.method},
      });
    }
    if (report.functions.size() > 40)
      os << "  ... (" << (report.functions.size() - 40) << " more)\n";
  }

  if (out) {
    (*out)["scanned_functions"] = int64_t(report.scannedFunctions);
    (*out)["libraries"] = std::move(jLibs);
    (*out)["functions"] = std::move(jFuncs);
    (*out)["out_of_distribution"] = report.outOfDistribution;
    if (!report.qualityNote.empty())
      (*out)["quality_note"] = report.qualityNote;
  }
  return text;
}
