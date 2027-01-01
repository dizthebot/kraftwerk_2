//===- UserSignatures.h - User-supplied function signatures ------*- C++ -*-===//
//
// A user's own library-function signatures, an overlay beside the prebuilt
// OSS index (OssIndex) for code with no public source to build a corpus from
// (e.g. a proprietary cmnlib/GPAppLib the user has already named in one
// binary). A signature stores the same canonical pseudo-C features OssIndex
// matches on -- an exact canonical-body hash, a 64-bit SimHash, rare integer
// constants, string literals and op/line counts -- plus the user's name and,
// optionally, a C prototype so a match can be typed. Captured from named
// functions in one session, matched against the stripped functions of
// another, and persisted as JSON.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_USER_SIGNATURES_H
#define KRAFTWERK_SERVICE_USER_SIGNATURES_H

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/Error.h"

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

namespace kraftwerk::service {

class Session;

struct UserSignature {
  std::string name;       // the user's name for the function
  std::string prototype;  // optional C decl, applied on a match
  std::string cHash;      // shortSha256Hex of the canonical pseudo-C body
  uint64_t simhash = 0;   // simhash64 of the same
  unsigned ops = 0;       // optimized-IR op count
  unsigned lines = 0;     // pseudo-C line count
  std::vector<int64_t> consts;      // rare integer constants (sorted)
  std::vector<std::string> strings; // string literals (sorted)
};

struct UserSigMatch {
  uint64_t addr = 0;
  size_t sig = 0;      // index into UserSignatureSet::sigs
  double score = 0.0;  // [0..1]
  std::string method;  // "exact-hash", "const-string", "simhash"
};

/// Extracts the canonical pseudo-C features of the function at `addr` into
/// `out` (name/prototype untouched). Mirrors OssIndex::extractFeatures so a
/// user signature matches the prebuilt index's notion of a function body.
void extractSigFeatures(Session &session, uint64_t addr, UserSignature &out);

class UserSignatureSet {
public:
  /// Loads a signature file; a missing file is an empty set (not an error).
  static llvm::Expected<UserSignatureSet> load(llvm::StringRef path);
  /// Writes the set as JSON, creating parent directories.
  llvm::Error save(llvm::StringRef path) const;

  /// Captures the function at `addr` (must be lift-able) as a signature named
  /// `name`, with an optional `prototype`, replacing any signature of the same
  /// name. Returns an error string when the body cannot be lifted.
  std::string capture(Session &session, uint64_t addr, llvm::StringRef name,
                      llvm::StringRef prototype);

  /// Matches every non-trivial function of `session` against the set; the best
  /// signature per function scoring >= `minScore`, highest first.
  std::vector<UserSigMatch> match(Session &session, double minScore,
                                  unsigned minInstructions = 5,
                                  const std::atomic<bool> *cancel = nullptr) const;

  std::vector<UserSignature> sigs;

  /// Resolves the default path: `explicit` if set, else $KRAFTWERK_USER_SIGS,
  /// else ~/.cache/kraftwerk/user-signatures.json.
  static std::string resolvePath(llvm::StringRef explicitPath = {});
};

} // namespace kraftwerk::service

#endif // KRAFTWERK_SERVICE_USER_SIGNATURES_H
