//===- UserSignatures.cpp - User-supplied function signatures -------------===//

#include "kraftwerk/Service/UserSignatures.h"

#include "kraftwerk/Service/LiftPipeline.h"
#include "kraftwerk/Service/OssIndex.h"
#include "kraftwerk/Service/Session.h"

#include "llvm/ADT/SmallString.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"

#include <algorithm>

using namespace kraftwerk;
using namespace kraftwerk::service;
using llvm::StringRef;

namespace {

unsigned popcount64(uint64_t x) {
  unsigned n = 0;
  for (; x; x &= x - 1)
    ++n;
  return n;
}

// Op-count proximity, identical in spirit to OssIndex's opsSimilarity.
double opsSimilarity(unsigned a, unsigned b) {
  if (a == 0 || b == 0)
    return a == b ? 1.0 : 0.0;
  double lo = std::min(a, b), hi = std::max(a, b);
  return lo / hi;
}

// A compact mirror of OssIndex::scoreSignature (no embeddings): exact body
// hash, then shared strings / rare constants / SimHash + op proximity.
double scoreUserSig(const UserSignature &q, const UserSignature &sig,
                    std::string &method) {
  if (!q.cHash.empty() && q.cHash == sig.cHash) {
    method = "exact-hash";
    if (q.ops >= 18)
      return 0.98;
    if (q.ops >= 10)
      return 0.92;
    return 0.84;
  }
  double opSim = opsSimilarity(q.ops, sig.ops);
  if (opSim < 0.40)
    return 0.0;

  unsigned sharedStrings = 0;
  for (const std::string &s : q.strings)
    if (std::binary_search(sig.strings.begin(), sig.strings.end(), s))
      ++sharedStrings;
  unsigned sharedConsts = 0;
  for (int64_t c : q.consts) {
    auto it = std::lower_bound(sig.consts.begin(), sig.consts.end(), c - 1);
    if (it != sig.consts.end() && *it <= c + 1)
      ++sharedConsts;
  }
  sharedConsts = unsigned(std::min<size_t>(
      sharedConsts, std::min(q.consts.size(), sig.consts.size())));

  double simHashSim = 0.0;
  if (q.simhash != 0 && sig.simhash != 0)
    simHashSim = 1.0 - double(popcount64(q.simhash ^ sig.simhash)) / 64.0;

  double score = 0.0;
  method.clear();
  if (sharedStrings > 0) {
    double strJac = double(sharedStrings) /
                    double(std::max<size_t>(
                        1, q.strings.size() + sig.strings.size() - sharedStrings));
    score = 0.45 * std::min(1.0, strJac) + 0.35 * simHashSim + 0.20 * opSim;
    if (sharedConsts > 0)
      score += 0.06;
    score = std::min(0.94, score);
    method = "const-string";
  } else if (sharedConsts >= 2) {
    double cJac = double(sharedConsts) /
                  double(std::max<size_t>(
                      1, q.consts.size() + sig.consts.size() - sharedConsts));
    score = std::min(0.93, 0.45 * std::min(1.0, cJac) + 0.35 * simHashSim + 0.20 * opSim);
    method = "const-string";
  } else if (simHashSim >= 0.84 && opSim >= 0.65 && q.ops >= 10) {
    score = 0.72 * simHashSim + 0.28 * opSim;
    if (sharedConsts == 1)
      score += 0.06;
    score = std::min(0.92, score);
    method = "simhash";
  }
  return score;
}

} // namespace

void service::extractSigFeatures(Session &session, uint64_t addr,
                                 UserSignature &out) {
  if (!session.image())
    return;
  // Mirror OssIndex::extractFeatures so the canonical body matches the
  // prebuilt index byte-for-byte.
  LiftRequest req;
  req.addr = addr;
  req.name = "sub_" + llvm::utohexstr(addr, true);
  req.abi = session.defaultAbi();
  req.optimize = true;
  req.resolve = true;
  req.wantLLVM = false;
  req.wantLLVMOpt = true;
  req.wantAsm = false;
  req.returnRax = !req.abi.empty();
  req.nameOf = [&session](uint64_t t) -> std::string {
    if (session.image()->importAt(t))
      return "";
    if (session.functionContaining(t) == t)
      return "sub_" + llvm::utohexstr(t, true);
    return "dat_" + llvm::utohexstr(t, true);
  };
  LiftResult lr = runLift(*session.image(), req);
  if (!lr.ok || lr.pseudoC.text.empty())
    return;
  out.ops = lr.ops;
  out.lines = unsigned(
      std::count(lr.pseudoC.text.begin(), lr.pseudoC.text.end(), '\n') + 1);
  std::string normC = canonicalizePseudoC(lr.pseudoC.text);
  out.cHash = shortSha256Hex(normC);
  out.simhash = simhash64(normC);
  out.consts = extractRareConstants(lr.pseudoC.text);
  out.strings = extractStringLiterals(lr.pseudoC.text);
}

std::string UserSignatureSet::capture(Session &session, uint64_t addr,
                                      StringRef name, StringRef prototype) {
  UserSignature s;
  s.name = name.str();
  s.prototype = prototype.str();
  extractSigFeatures(session, addr, s);
  if (s.cHash.empty())
    return "could not lift the function at " + llvm::utohexstr(addr, true);
  // Replace any signature of the same name (re-capturing updates it).
  for (UserSignature &e : sigs)
    if (e.name == s.name) {
      e = std::move(s);
      return name.str();
    }
  sigs.push_back(std::move(s));
  return name.str();
}

std::vector<UserSigMatch>
UserSignatureSet::match(Session &session, double minScore,
                        unsigned minInstructions,
                        const std::atomic<bool> *cancel) const {
  std::vector<UserSigMatch> out;
  if (sigs.empty())
    return out;
  for (const FunctionInfo &f : session.functions()) {
    if (cancel && cancel->load())
      break;
    if (f.instructions < minInstructions)
      continue;
    UserSignature q;
    extractSigFeatures(session, f.addr, q);
    if (q.cHash.empty())
      continue;
    double best = 0.0;
    size_t bestSig = 0;
    std::string bestMethod;
    for (size_t i = 0; i < sigs.size(); ++i) {
      std::string m;
      double sc = scoreUserSig(q, sigs[i], m);
      if (sc > best) {
        best = sc;
        bestSig = i;
        bestMethod = m;
      }
    }
    if (best >= minScore)
      out.push_back({f.addr, bestSig, best, bestMethod});
  }
  std::sort(out.begin(), out.end(), [](const UserSigMatch &a, const UserSigMatch &b) {
    return a.score != b.score ? a.score > b.score : a.addr < b.addr;
  });
  return out;
}

std::string UserSignatureSet::resolvePath(StringRef explicitPath) {
  if (!explicitPath.empty())
    return explicitPath.str();
  if (const char *env = std::getenv("KRAFTWERK_USER_SIGS"); env && *env)
    return std::string(env);
  if (const char *home = std::getenv("HOME"); home && *home) {
    llvm::SmallString<256> p(home);
    llvm::sys::path::append(p, ".cache", "kraftwerk", "user-signatures.json");
    return std::string(p);
  }
  return {};
}

llvm::Expected<UserSignatureSet> UserSignatureSet::load(StringRef path) {
  UserSignatureSet set;
  auto buf = llvm::MemoryBuffer::getFile(path);
  if (!buf) // a missing file is simply an empty set
    return set;
  llvm::Expected<llvm::json::Value> v = llvm::json::parse((*buf)->getBuffer());
  if (!v)
    return v.takeError();
  const llvm::json::Object *root = v->getAsObject();
  if (!root)
    return llvm::createStringError("signature file is not a JSON object");
  const llvm::json::Array *arr = root->getArray("signatures");
  if (!arr)
    return set;
  for (const llvm::json::Value &sv : *arr) {
    const llvm::json::Object *o = sv.getAsObject();
    if (!o)
      continue;
    UserSignature s;
    s.name = o->getString("name").value_or("").str();
    s.prototype = o->getString("prototype").value_or("").str();
    s.cHash = o->getString("cHash").value_or("").str();
    if (auto sh = o->getString("simhash"))
      StringRef(*sh).getAsInteger(0, s.simhash);
    s.ops = unsigned(o->getInteger("ops").value_or(0));
    s.lines = unsigned(o->getInteger("lines").value_or(0));
    if (const llvm::json::Array *cs = o->getArray("consts"))
      for (const llvm::json::Value &c : *cs)
        if (auto n = c.getAsInteger())
          s.consts.push_back(*n);
    if (const llvm::json::Array *ss = o->getArray("strings"))
      for (const llvm::json::Value &c : *ss)
        if (auto t = c.getAsString())
          s.strings.push_back(t->str());
    std::sort(s.consts.begin(), s.consts.end());
    std::sort(s.strings.begin(), s.strings.end());
    if (!s.name.empty() && !s.cHash.empty())
      set.sigs.push_back(std::move(s));
  }
  return set;
}

llvm::Error UserSignatureSet::save(StringRef path) const {
  llvm::json::Array arr;
  for (const UserSignature &s : sigs) {
    llvm::json::Object o;
    o["name"] = s.name;
    if (!s.prototype.empty())
      o["prototype"] = s.prototype;
    o["cHash"] = s.cHash;
    o["simhash"] = "0x" + llvm::utohexstr(s.simhash);
    o["ops"] = int64_t(s.ops);
    o["lines"] = int64_t(s.lines);
    llvm::json::Array cs;
    for (int64_t c : s.consts)
      cs.push_back(c);
    o["consts"] = std::move(cs);
    llvm::json::Array ss;
    for (const std::string &t : s.strings)
      ss.push_back(t);
    o["strings"] = std::move(ss);
    arr.push_back(std::move(o));
  }
  llvm::json::Object root;
  root["version"] = 1;
  root["signatures"] = std::move(arr);

  llvm::SmallString<256> dir(path);
  llvm::sys::path::remove_filename(dir);
  if (!dir.empty())
    if (std::error_code ec = llvm::sys::fs::create_directories(dir))
      return llvm::createStringError(ec, "cannot create " + dir);
  std::error_code ec;
  llvm::raw_fd_ostream os(path, ec);
  if (ec)
    return llvm::createStringError(ec, "cannot write " + path);
  os << llvm::formatv("{0:2}", llvm::json::Value(std::move(root)));
  return llvm::Error::success();
}
