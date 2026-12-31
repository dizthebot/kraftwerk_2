//===- OssIndex.h - Local multi-version OSS function & CVE index -*- C++ -*-===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// Identifies statically linked / stripped open-source library functions and
// estimates library versions from a local SQLite index (`oss-index.db`) built
// over multi-version OSS corpora (see docs/re-model-plan.md, Phase 3).
//
// Supports two complementary matching tiers:
//   1. Zero-model structural matching (canonicalized pseudo-C hash + rare
//      integer constants + string literals + op-count proximity).
//   2. Optional semantic embedding matching (Model B contrastive encoder via
//      an OpenAI-compatible `/v1/embeddings` endpoint against int8-quantized
//      unit vectors stored in the index).
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_OSS_INDEX_H
#define KRAFTWERK_SERVICE_OSS_INDEX_H

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Error.h"
#include "llvm/Support/JSON.h"

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

struct sqlite3;

namespace kraftwerk::service {

class Session;

struct OssFunctionMatch {
  uint64_t addr = 0;
  std::string project;
  std::string funcName;
  std::vector<std::string> versions; // versions containing this exact/matched variant
  bool discriminating = false;       // true when versions is a strict subset of project versions
  double score = 0.0;                // [0.0..1.0]
  std::string method;                // "exact-hash", "const-string", "embedding"
};

struct OssLibraryMatch {
  std::string project;
  std::string bestVersion;           // single top-ranked version
  std::string versionRange;          // e.g. "1.2.11" or "1.2.11..1.2.12"
  std::vector<std::string> topVersions;
  unsigned matchedFunctions = 0;
  unsigned discriminatingFunctions = 0;
  double confidence = 0.0;           // [0.0..1.0]
};

struct OssBinaryReport {
  std::vector<OssLibraryMatch> libraries;
  std::vector<OssFunctionMatch> functions;
  unsigned scannedFunctions = 0;
  /// True when the matches look like noise against an out-of-distribution
  /// image: many unrelated projects, none forming a real cluster (e.g. a
  /// whole hypervisor "matching" curl + sqlite + libpng at a few functions
  /// each). `apply_names` refuses in this state unless forced.
  bool outOfDistribution = false;
  /// One line explaining `outOfDistribution`, empty when the report is clean.
  std::string qualityNote;
};

struct OssApplyResult {
  unsigned renamed = 0;
  unsigned typed = 0;        // of those, how many also got a library prototype
  bool refused = false;      // out-of-distribution and not forced
  std::string reason;        // why refused
  std::vector<uint64_t> addrs; // addresses actually renamed
};

struct OssMatchOptions {
  /// Optional restrict to these lower-cased project names (empty = all).
  std::set<std::string> projectFilter;
  /// Minimum instruction count for a binary function to be lifted & matched.
  unsigned minInstructions = 5;
  /// Hard cap on how many functions to lift in one binary (0 = unlimited).
  unsigned maxFunctions = 2000;
  /// Minimum score [0..1] to report a function match.
  double minScore = 0.65;
  /// Optional OpenAI-compatible embeddings base URL (e.g. "http://127.0.0.1:8081/v1").
  std::string embeddingEndpoint;
  /// Model name passed to `/v1/embeddings` (optional).
  std::string embeddingModel;
};

/// Canonicalizes lifted pseudo-C by stripping function headers, masking
/// addresses (`sub_*`, `dat_*`, `loc_*`, wide hex immediates) and auto-named
/// temporaries (`tN`, `ret_N`, `local_X`, `buf_X`, `arg_X`), and collapsing
/// whitespace. Identical to scripts/re-model/build_oss_index.py.
std::string canonicalizePseudoC(llvm::StringRef code);

/// First 16 hex chars (64 bits) of SHA-256 of `text`.
std::string shortSha256Hex(llvm::StringRef text);

/// 64-bit SimHash over word 3-shingles of canonicalized pseudo-C (robust to
/// single-line CVE patch diffs and minor register/block renamings).
uint64_t simhash64(llvm::StringRef normC);

/// Extracts non-trivial rare integer constants (|v| >= 0x100, excluding
/// common powers-of-two / masks) from pseudo-C text.
std::vector<int64_t> extractRareConstants(llvm::StringRef code);

/// Extracts double-quoted string literals of length >= 5 from pseudo-C text.
std::vector<std::string> extractStringLiterals(llvm::StringRef code);

/// Resolves the default OSS index path: `explicitPath` if non-empty, else
/// `$KRAFTWERK_OSS_INDEX` if set, else `~/.cache/kraftwerk/oss-index.db` if it
/// exists on disk.
std::string resolveOssIndexPath(llvm::StringRef explicitPath = {});

/// Read-only handle to a local SQLite OSS function & version index.
class OssIndex {
public:
  OssIndex() = default;
  ~OssIndex();
  OssIndex(const OssIndex &) = delete;
  OssIndex &operator=(const OssIndex &) = delete;

  static llvm::Expected<std::unique_ptr<OssIndex>> open(llvm::StringRef dbPath);

  unsigned embeddingDim() const { return embDim_; }
  std::string embeddingModel() const { return embModel_; }
  unsigned projectCount() const { return unsigned(projects_.size()); }
  unsigned signatureCount() const { return unsigned(sigs_.size()); }

  /// Identifies embedded OSS libraries, version ranges, and matched stripped
  /// functions across `session`.
  OssBinaryReport matchBinary(Session &session, const OssMatchOptions &opts = {},
                              const std::atomic<bool> *cancel = nullptr) const;

  /// Resolves stripped candidate addresses for a specific OSS function name
  /// (used by `lib/Service/CVE.cpp` when symbol + string-xref lookup finds no
  /// candidates).
  std::vector<OssFunctionMatch>
  findFunctionCandidates(Session &session,
                         const std::set<std::string> &projectFilter,
                         llvm::StringRef funcName, unsigned maxCandidates = 3,
                         const std::atomic<bool> *cancel = nullptr,
                         llvm::StringRef embeddingEndpoint = {},
                         llvm::StringRef embeddingModel = {}) const;

  /// Formats `report` as concise human-readable text and optional JSON.
  static std::string formatReport(const OssBinaryReport &report,
                                  llvm::json::Object *out = nullptr);

  /// Renames the high-confidence (score >= 0.85) matches of `report` that are
  /// still `sub_*` in `session`, tagging them with provenance "oss_identify"
  /// so `reset_names` can undo the batch, and — when the type library knows
  /// the name — applies that function's prototype so its arguments show typed
  /// (OssApplyResult::typed counts those). Refuses without renaming when the
  /// report is out-of-distribution unless `force` is true. The threshold 0.85
  /// is the minimum score to apply.
  static OssApplyResult applyNames(Session &session,
                                   const OssBinaryReport &report,
                                   bool force = false);

private:
  struct Project {
    int64_t id = 0;
    std::string name;
    std::string lowerName;
    std::vector<int64_t> versionIds; // sorted by ord
  };

  struct Version {
    int64_t id = 0;
    int64_t projectId = 0;
    std::string version;
    int ord = 0;
  };

  struct Signature {
    int64_t id = 0;
    int64_t projectId = 0;
    std::string funcName;
    std::vector<int64_t> versionIds;
    std::vector<int64_t> allVersionIds;
    std::string normCHash;
    std::string normIrHash;
    uint64_t normCSimHash = 0;
    unsigned irOps = 0;
    unsigned nLines = 0;
    std::vector<int64_t> consts;
    std::vector<std::string> strings;
    std::vector<int8_t> embedding; // length == embDim_ or 0
  };

  struct QueryFeatures {
    uint64_t addr = 0;
    std::string normC;
    std::string normCHash;
    uint64_t normCSimHash = 0;
    unsigned irOps = 0;
    unsigned nLines = 0;
    std::vector<int64_t> consts;
    std::vector<std::string> strings;
    std::vector<int8_t> embedding; // quantized unit vector if computed
  };

  QueryFeatures extractFeatures(Session &session, uint64_t addr) const;
  double scoreSignature(const QueryFeatures &q, const Signature &sig,
                        std::string &methodOut) const;
  std::vector<std::string> versionNamesFor(const std::vector<int64_t> &ids) const;
  bool projectMatchesFilter(int64_t projectId,
                            const std::set<std::string> &filter) const;

  sqlite3 *db_ = nullptr;
  unsigned embDim_ = 0;
  std::string embModel_;
  std::vector<Project> projects_;
  std::map<int64_t, size_t> projectIdx_;
  std::map<int64_t, Version> versions_;
  std::vector<Signature> sigs_;
  std::map<std::string, std::vector<size_t>> byCHash_;
  std::map<int64_t, std::vector<size_t>> byConst_;
  std::map<std::string, std::vector<size_t>> byString_;
  std::map<std::string, std::vector<size_t>> byFuncName_;
};

} // namespace kraftwerk::service

#endif // KRAFTWERK_SERVICE_OSS_INDEX_H
