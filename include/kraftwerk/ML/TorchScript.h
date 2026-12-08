//===- TorchScript.h - The code of TorchScript archives ---------*- C++ -*-===//
//
// torch.jit.save writes the model's code as Python-like source under
// code/__torch__/... . torch.jit.load compiles it with the TorchScript
// compiler: no Python runs, but the code does (class __setstate__ methods
// while loading, forward and the others when the model is used). This
// reads the source, finds what it calls and judges each name: libtorch's
// own operators, classes defined in the archive, custom operator libraries
// (which the loading program has to provide), file access (aten::save,
// aten::from_file) and names TorchScript does not have at all.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_ML_TORCHSCRIPT_H
#define KRAFTWERK_ML_TORCHSCRIPT_H

#include "kraftwerk/ML/Pickle.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"

#include <string>
#include <vector>

namespace kraftwerk::ml::ts {

struct CodeFile {
  std::string name; ///< Relative to code/: "__torch__/a/b.py".
  std::string text;
  uint64_t entryOffset = 0; ///< Zip local header of the entry.
};

struct Site {
  unsigned file = 0, line = 0; ///< Line is 1-based.
};

/// A name the code calls or refers to, with its verdict.
struct Call {
  std::string name;
  /// "operator", "custom operator", "custom class", "class", "function",
  /// "builtin", "foreign".
  std::string kind;
  Verdict verdict = Verdict::Allowed;
  std::string why;
  unsigned count = 0;
  bool atLoad = false; ///< Used in a __setstate__ method.
  std::vector<Site> sites; ///< The first 16.
};

struct Method {
  unsigned file = 0, line = 0;
  std::string cls, name;
};

struct CodeFinding {
  Site at;
  Severity severity = Severity::Warning;
  std::string message;
};

struct Report {
  std::vector<CodeFile> files;
  std::vector<std::string> classes;  ///< Qualified: __torch__.a.b.C.
  std::vector<std::string> functions; ///< Module-level defs, qualified.
  std::vector<Method> methods;
  std::vector<Call> calls; ///< Sorted worst first, then by name.
  std::vector<CodeFinding> findings;
  Verdict verdict = Verdict::Allowed;
  uint64_t lines = 0;
};

/// The qualified module of a code file: "__torch__/a/b.py" -> "__torch__.a.b".
std::string moduleOf(llvm::StringRef file);

Report analyze(std::vector<CodeFile> files);

/// Files, classes, __setstate__ methods, calls and findings.
void printReport(const Report &r, llvm::raw_ostream &os, size_t maxItems = 50);

} // namespace kraftwerk::ml::ts

#endif
