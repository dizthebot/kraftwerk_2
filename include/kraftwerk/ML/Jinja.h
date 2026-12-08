//===- Jinja.h - Chat template parser and lint ------------------*- C++ -*-===//
//
// The one program a GGUF carries is its chat template (Jinja). This parses
// the subset chat templates use (statements if/for/set/macro/call/filter,
// expressions, filters, tests) into an AST without rendering anything, and
// lints it for template injection: dunder attribute access, the attr
// filter and attribute= arguments reaching dunders, names built from string
// pieces, gadget objects (self, cycler, joiner, lipsum), loading other
// templates, very long or deeply nested templates, and text the template
// emits into every prompt. What the parser does not know is a finding,
// never a failure.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_ML_JINJA_H
#define KRAFTWERK_ML_JINJA_H

#include "kraftwerk/ML/Pickle.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/Support/raw_ostream.h"

#include <memory>
#include <string>
#include <vector>

namespace kraftwerk::ml::jinja {

struct Node;
using NodeP = std::unique_ptr<Node>;

struct Node {
  enum class K : uint8_t {
    // Statements.
    Data, Output, If, For, Set, SetBlock, Macro, CallBlock, FilterBlock,
    Break, Continue, Do, Generation, Block, Load, // include/import/extends
    // Expressions.
    Name, Str, Int, Float, Bool, None, List, Tuple, Dict, Pair, Attr, Item,
    Slice, Call, Kwarg, StarArg, Filter, Test, Unary, Binary, Cond,
  };
  K k;
  std::string s; ///< Name, string value, operator, filter/test/attr name.
  double num = 0;
  int64_t i = 0; ///< Int value; Test: negated; For: recursive.
  unsigned line = 0, col = 0;
  /// Expression tree height (the parser keeps it at most kMaxNesting).
  unsigned height = 1;
  /// Expression children; statement header expressions (see Jinja.cpp).
  std::vector<NodeP> a;
  std::vector<NodeP> body, orelse;
};

/// Deeper expressions or statements are a parse error (and keep every
/// recursive walk of the tree bounded).
constexpr unsigned kMaxNesting = 256;

struct Diag {
  unsigned line = 0, col = 0;
  Severity severity = Severity::Warning;
  std::string message;
};

struct Template {
  std::vector<NodeP> body;
  std::vector<Diag> errors; ///< Syntax problems (the AST is partial).
  unsigned maxDepth = 0;    ///< Deepest statement nesting.
};

Template parse(llvm::StringRef source);

struct LintReport {
  bool parsed = false;          ///< No syntax errors.
  std::vector<Diag> findings;   ///< Syntax errors and lint, by position.
  /// Literal text the template emits (runs of words): line, conditional
  /// (inside if/for), text.
  std::vector<std::tuple<unsigned, bool, std::string>> emitted;
  size_t length = 0;
  unsigned maxDepth = 0;
  std::string sha256;           ///< Hex digest of the template bytes.
  std::string knownAs;          ///< Name of a known template with that hash.
  Verdict verdict = Verdict::Allowed;
};

LintReport lint(llvm::StringRef source);

/// Known templates (hashes only): built in, plus lines "SHA256 NAME" from a
/// file. Returns false if the file cannot be read.
bool loadKnownTemplates(llvm::StringRef path, std::string &error);
std::string knownTemplateName(llvm::StringRef sha256Hex);

void printLint(const LintReport &r, llvm::raw_ostream &os);
/// The AST as an indented tree (for tests and debugging).
void dumpTemplate(const Template &t, llvm::raw_ostream &os);

} // namespace kraftwerk::ml::jinja

#endif
