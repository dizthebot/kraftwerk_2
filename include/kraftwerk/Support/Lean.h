//===- Lean.h - Lean 4 proofs of deobfuscation steps ------------*- C++ -*-===//
//
// Optional, independent verification of what deobfuscation decided with
// Z3: every accepted step (an opaque predicate, a constant value, a stack
// offset, a path condition, an MBA rewrite) is recorded as a Lean 4
// theorem over BitVec and proven with bv_decide, whose LRAT certificate
// Lean checks. A bug in Kraftwerk's encoding, in Z3 or in SiMBA then shows
// up as a failed theorem with a counterexample.
//
// Recording is per thread: a RecordScope around a lift collects the
// theorems that the provers on that thread add (lib/MBA/LeanExport.cpp
// translates their Z3 terms). run() writes them to .lean files and runs
// `lean` on them.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SUPPORT_LEAN_H
#define KRAFTWERK_SUPPORT_LEAN_H

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"

#include <cstdint>
#include <string>
#include <vector>

namespace kraftwerk::lean {

enum class Status { Pending, Proven, Failed, Timeout, Error };
const char *statusName(Status s);

struct Theorem {
  std::string name;     ///< kw_1, kw_2, ...
  std::string kind;     ///< "opaque predicate", "MBA rewrite", ...
  uint64_t addr = 0;    ///< 0 if unknown
  std::string claim;    ///< what the step relies on, in words
  std::string text;     ///< the Lean theorem (statement and proof)
  unsigned inputs = 0;  ///< free bit-vector variables
  unsigned inputBits = 0;
  Status status = Status::Pending;
  std::string message;  ///< Lean's error, for failed theorems
  // Where it was written (run()).
  std::string file;
  unsigned firstLine = 0, lastLine = 0;
};

struct Recording {
  std::vector<Theorem> theorems;
  /// Steps that could not be written as a theorem, with the reason.
  std::vector<std::string> skipped;
  /// Theorems beyond this are counted in `dropped`, not kept.
  unsigned maxTheorems = 1000;
  unsigned dropped = 0;
  /// Identical statements are recorded once.
  std::vector<std::string> seen;
};

/// Collects the steps proven on this thread while it lives (nestable: the
/// innermost scope records). With `processWide`, steps on every thread
/// that has no scope of its own are collected too (command-line tools,
/// whose passes run on a thread pool; one such scope at a time).
class RecordScope {
public:
  explicit RecordScope(Recording &r, bool processWide = false);
  ~RecordScope();
  RecordScope(const RecordScope &) = delete;
  RecordScope &operator=(const RecordScope &) = delete;

private:
  Recording *outer;
  bool processWide;
};

/// The recording of this thread, or null: provers check it to decide
/// whether to record (and to skip their proof caches, so every step comes
/// with its statement).
Recording *active();

/// Adds a theorem to the active recording. `body` is the Lean text after
/// `theorem NAME`: binders, `: statement := by ...`. Duplicates (same
/// body) are dropped.
void add(llvm::StringRef kind, uint64_t addr, llvm::StringRef claim,
         llvm::StringRef body, unsigned inputs, unsigned inputBits);
void skip(llvm::StringRef reason);

struct RunOptions {
  std::string lean;          ///< executable; empty: findLean("")
  /// Per file: at least this, and enough for every theorem in it to use
  /// its full SAT time.
  unsigned timeoutSec = 600;
  /// Per theorem (bv_decide's SAT solver). Linear MBA identities over 4-5
  /// 32-bit inputs take about a minute; products of two 64-bit inputs
  /// usually do not finish (SAT cannot do multiplier equivalence).
  unsigned satTimeoutSec = 120;
  unsigned perFile = 40;     ///< theorems per file
  unsigned jobs = 0;         ///< files checked at once; 0: half the cores
  std::string workDir;       ///< empty: a new temporary directory
  std::string title;         ///< first comment line of each file
  /// Delete the files (and a temporary directory) when every theorem was
  /// proven; otherwise they stay for a look.
  bool removeIfAllProven = false;
};

struct RunResult {
  bool ran = false;
  std::string error; ///< why Lean did not run
  std::string lean, version;
  std::string workDir;
  std::vector<std::string> files;
  double seconds = 0;
  unsigned proven = 0, failed = 0, timeout = 0, errors = 0;
};

/// The `lean` executable: `hint` if given, $KRAFTWERK_LEAN, `lean` on
/// PATH, ~/.elan/bin/lean. Empty if none.
std::string findLean(llvm::StringRef hint);

/// The text of one .lean file holding `theorems` (sets their line ranges).
std::string fileText(std::vector<Theorem *> theorems, llvm::StringRef title,
                     unsigned satTimeoutSec);

/// Writes the theorems to files and checks them with Lean, setting each
/// theorem's status. Without Lean: ran = false and an error; the files are
/// still written.
RunResult run(Recording &r, const RunOptions &o);

/// A text report: totals, then every theorem not proven (with Lean's
/// message), then the steps that could not be stated.
void printReport(const Recording &r, const RunResult &res,
                 llvm::raw_ostream &os, bool listProven = false);

/// Maps Lean's messages for one file onto its theorems (exposed for tests).
void applyMessages(llvm::StringRef output, llvm::StringRef file,
                   std::vector<Theorem *> &theorems, bool timedOut);

} // namespace kraftwerk::lean

#endif
