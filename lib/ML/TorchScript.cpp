//===- TorchScript.cpp - The code of TorchScript archives -------*- C++ -*-===//

#include "kraftwerk/ML/TorchScript.h"

#include "llvm/ADT/StringMap.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/FormatVariadic.h"

#include <algorithm>
#include <map>

using namespace llvm;

namespace kraftwerk::ml::ts {

std::string moduleOf(StringRef file) {
  file.consume_back(".py");
  std::string m = file.str();
  std::replace(m.begin(), m.end(), '/', '.');
  return m;
}

namespace {

bool isIdStart(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
}
bool isId(char c) { return isIdStart(c) || (c >= '0' && c <= '9'); }

/// Operator namespaces libtorch registers itself (torch.ops.<ns>).
bool builtinNamespace(StringRef ns) {
  static const char *names[] = {
      "aten",     "prim",   "quantized", "_quantized", "profiler",
      "cuda",     "mkldnn", "onednn",    "fbgemm",     "prepacked",
      "_nnapi",   "xnnpack", "quantized_decomposed", "_c10d_functional",
      "c10d",     "_dtensor", "inductor", "higher_order", "mkl", "_caffe2",
      "rngprims", "sparse",  "vulkan_prepack", "metal_prepack", "debugprims"};
  for (const char *n : names)
    if (ns == n)
      return true;
  return false;
}

/// Python modules that do not exist in TorchScript: code naming them does
/// not compile, so a file holding it fails to load (or was not written by
/// torch.jit.save).
bool foreignModule(StringRef head) {
  static const char *names[] = {
      "os",       "sys",     "subprocess", "socket",  "shutil", "pathlib",
      "importlib", "ctypes", "pickle",     "marshal", "io",     "builtins",
      "requests", "urllib",  "http",       "base64",  "codecs", "pty",
      "posix",    "nt",      "runpy",      "code",    "inspect", "types"};
  for (const char *n : names)
    if (head == n)
      return true;
  return false;
}

/// Python builtins TorchScript does not have.
bool foreignBuiltin(StringRef n) {
  static const char *names[] = {
      "exec",  "eval",   "compile", "__import__", "open",  "globals",
      "locals", "vars",  "input",   "breakpoint", "setattr", "delattr",
      "memoryview", "__builtins__", "help"};
  for (const char *x : names)
    if (n == x)
      return true;
  return false;
}

struct Token {
  enum Kind { Name, Punct, Other } kind;
  StringRef text;
  unsigned line;
  unsigned indent; ///< Indentation of the line the token is on.
  bool lineStart;  ///< First token of its logical line.
};

/// Python-like tokens: names (dotted names are built by the caller),
/// punctuation; strings, numbers and comments skipped.
std::vector<Token> tokenize(StringRef s) {
  std::vector<Token> out;
  unsigned line = 1, indent = 0;
  bool atLineStart = true;
  int depth = 0; // brackets: newlines inside do not end a logical line
  size_t i = 0, n = s.size();
  while (i < n) {
    char c = s[i];
    if (c == '\n') {
      ++line;
      ++i;
      if (depth == 0) {
        atLineStart = true;
        indent = 0;
        while (i < n && (s[i] == ' ' || s[i] == '\t'))
          ++indent, ++i;
      }
      continue;
    }
    if (c == ' ' || c == '\t' || c == '\r' || c == '\\') {
      ++i;
      continue;
    }
    if (c == '#') {
      while (i < n && s[i] != '\n')
        ++i;
      continue;
    }
    bool ls = atLineStart && depth == 0;
    if (c == '"' || c == '\'') {
      // Strings, incl. triple-quoted ones.
      bool triple = i + 2 < n && s[i + 1] == c && s[i + 2] == c;
      size_t j = i + (triple ? 3 : 1);
      while (j < n) {
        if (s[j] == '\\') {
          j += 2;
          continue;
        }
        if (s[j] == '\n') {
          if (!triple)
            break;
          ++line;
        }
        if (s[j] == c && (!triple || (j + 2 < n && s[j + 1] == c &&
                                      s[j + 2] == c))) {
          j += triple ? 3 : 1;
          break;
        }
        ++j;
      }
      out.push_back({Token::Other, s.slice(i, j), line, indent, ls});
      atLineStart = false;
      i = j;
      continue;
    }
    if (isIdStart(c)) {
      size_t j = i;
      while (j < n && isId(s[j]))
        ++j;
      out.push_back({Token::Name, s.slice(i, j), line, indent, ls});
      atLineStart = false;
      i = j;
      continue;
    }
    if (c >= '0' && c <= '9') {
      size_t j = i;
      while (j < n && (isId(s[j]) || s[j] == '.' ||
                       ((s[j] == '-' || s[j] == '+') &&
                        (s[j - 1] == 'e' || s[j - 1] == 'E'))))
        ++j;
      out.push_back({Token::Other, s.slice(i, j), line, indent, ls});
      atLineStart = false;
      i = j;
      continue;
    }
    if (c == '(' || c == '[' || c == '{')
      ++depth;
    else if ((c == ')' || c == ']' || c == '}') && depth > 0)
      --depth;
    out.push_back({Token::Punct, s.slice(i, i + 1), line, indent, ls});
    atLineStart = false;
    ++i;
  }
  return out;
}

class Analyzer {
public:
  explicit Analyzer(Report &r) : r(r) {}
  void run();

private:
  Report &r;
  StringSet<> classes, functions;
  std::map<std::string, Call> calls;

  void collectDefinitions(unsigned f, const std::vector<Token> &t);
  void scan(unsigned f, const std::vector<Token> &t);
  void use(const std::string &name, bool call, Site at, bool atLoad);
  void classify(Call &c);
};

void Analyzer::collectDefinitions(unsigned f, const std::vector<Token> &t) {
  std::string mod = moduleOf(r.files[f].name);
  for (size_t i = 0; i + 1 < t.size(); ++i) {
    if (!t[i].lineStart || t[i].kind != Token::Name ||
        t[i + 1].kind != Token::Name)
      continue;
    if (t[i].text == "class" && t[i].indent == 0) {
      std::string q = mod + "." + t[i + 1].text.str();
      if (!classes.insert(q).second)
        r.findings.push_back({{f, t[i].line}, Severity::Warning,
                              "class " + q + " defined twice"});
      else
        r.classes.push_back(q);
    } else if (t[i].text == "def" && t[i].indent == 0) {
      std::string q = mod + "." + t[i + 1].text.str();
      functions.insert(q);
      r.functions.push_back(q);
    }
  }
}

void Analyzer::scan(unsigned f, const std::vector<Token> &t) {
  std::string cls;
  unsigned clsIndent = 0, defIndent = 0;
  bool inDef = false, inSetstate = false;
  for (size_t i = 0; i < t.size(); ++i) {
    const Token &k = t[i];
    if (k.lineStart) {
      if (inDef && k.indent <= defIndent)
        inDef = inSetstate = false;
      if (!cls.empty() && k.indent <= clsIndent &&
          !(k.kind == Token::Name && k.text == "def" && k.indent > clsIndent))
        cls.clear();
      if (k.kind == Token::Name && k.text == "class" && i + 1 < t.size()) {
        cls = t[i + 1].text.str();
        clsIndent = k.indent;
        ++i;
        continue;
      }
      if (k.kind == Token::Name && k.text == "def" && i + 1 < t.size()) {
        inDef = true;
        defIndent = k.indent;
        StringRef name = t[i + 1].text;
        inSetstate = name == "__setstate__";
        r.methods.push_back({f, k.line, cls, name.str()});
        ++i;
        continue;
      }
    }
    if (k.kind != Token::Name)
      continue;
    // Attribute of an expression ("(m).forward", "x.size"): not a name of
    // its own; only names at the head of a dotted chain count.
    if (i > 0 && t[i - 1].kind == Token::Punct && t[i - 1].text == ".")
      continue;
    std::string name = k.text.str();
    size_t j = i + 1;
    while (j + 1 < t.size() && t[j].kind == Token::Punct && t[j].text == "." &&
           t[j + 1].kind == Token::Name) {
      name += "." + t[j + 1].text.str();
      j += 2;
    }
    bool call = j < t.size() && t[j].kind == Token::Punct && t[j].text == "(";
    use(name, call, {f, k.line}, inSetstate);
    i = j - 1;
  }
}

void Analyzer::use(const std::string &name, bool call, Site at, bool atLoad) {
  StringRef n = name;
  StringRef head = n.split('.').first;
  bool keep = false;
  std::string key = name;
  if (head == "torch" || head == "ops" || head == "__torch__") {
    keep = n.contains('.');
    // A method of an operator result ("torch.ops.x.y.default") stays.
    if (head == "__torch__") {
      // Longest defined prefix: __torch__.a.b.C.method -> __torch__.a.b.C.
      StringRef p = n;
      while (p.contains('.') && !classes.count(p) && !functions.count(p))
        p = p.rsplit('.').first;
      if (classes.count(p) || functions.count(p))
        key = p.str();
    }
  } else if (foreignModule(head) && n.contains('.')) {
    keep = true;
  } else if (call && !n.contains('.') && foreignBuiltin(n)) {
    keep = true;
  }
  if (!keep)
    return;
  Call &c = calls[key];
  if (c.name.empty())
    c.name = key;
  ++c.count;
  c.atLoad |= atLoad;
  if (c.sites.size() < 16)
    c.sites.push_back(at);
}

void Analyzer::classify(Call &c) {
  StringRef n = c.name;
  auto parts = [&](unsigned skip) {
    SmallVector<StringRef, 6> v;
    n.split(v, '.');
    return std::vector<StringRef>(v.begin() + std::min<size_t>(skip, v.size()),
                                  v.end());
  };
  auto fileOp = [&](StringRef op) -> bool {
    if (op == "save") {
      c.verdict = Verdict::Dangerous;
      c.why = "aten::save writes a tensor to a file named by the code";
      return true;
    }
    if (op == "from_file") {
      c.verdict = Verdict::Unknown;
      c.why = "aten::from_file reads a file named by the code into a tensor";
      return true;
    }
    return false;
  };
  if (n.starts_with("__torch__.")) {
    if (classes.count(n)) {
      c.kind = "class";
      c.why = "defined in code/";
    } else if (functions.count(n)) {
      c.kind = "function";
      c.why = "defined in code/";
    } else {
      c.kind = "class";
      c.verdict = Verdict::Unknown;
      c.why = "not defined in code/: torch.jit.load fails";
    }
    return;
  }
  if (n.starts_with("torch.ops.") || n.starts_with("ops.")) {
    auto p = parts(n.starts_with("ops.") ? 1 : 2);
    StringRef ns = p.empty() ? "" : p[0];
    StringRef op = p.size() > 1 ? p[1] : "";
    if (builtinNamespace(ns)) {
      c.kind = "operator";
      if (!fileOp(op))
        c.why = "libtorch operator";
    } else {
      c.kind = "custom operator";
      c.verdict = Verdict::Unknown;
      c.why = "operator namespace '" + ns.str() +
              "' is not libtorch's: native code the loading program has to "
              "load (torch.ops.load_library), or the load fails";
    }
    return;
  }
  if (n.starts_with("torch.classes.")) {
    auto p = parts(2);
    StringRef ns = p.empty() ? "" : p[0];
    c.kind = "custom class";
    if (builtinNamespace(ns) || ns == "_TorchScriptTesting" || ns == "dist_c10d" ||
        ns == "c10d" || ns == "rpc" || ns == "dist_rpc") {
      c.why = "libtorch class";
    } else {
      c.verdict = Verdict::Unknown;
      c.why = "class namespace '" + ns.str() +
              "' is not libtorch's: native code the loading program has to "
              "load";
    }
    return;
  }
  if (n.starts_with("torch.")) {
    c.kind = "operator";
    auto p = parts(1);
    if (!fileOp(p.back()))
      c.why = "aten operator";
    return;
  }
  c.kind = "foreign";
  c.verdict = Verdict::Unknown;
  c.why = n.contains('.')
              ? "Python module '" + n.split('.').first.str() +
                    "' does not exist in TorchScript: the code does not "
                    "compile and torch.jit.load fails (not written by "
                    "torch.jit.save)"
              : "'" + n.str() +
                    "' is not a TorchScript builtin: the code does not "
                    "compile and torch.jit.load fails";
}

void Analyzer::run() {
  std::vector<std::vector<Token>> toks(r.files.size());
  for (unsigned f = 0; f < r.files.size(); ++f) {
    StringRef text = r.files[f].text;
    r.lines += text.count('\n') + (!text.empty() && !text.ends_with("\n"));
    toks[f] = tokenize(text);
    collectDefinitions(f, toks[f]);
  }
  for (unsigned f = 0; f < r.files.size(); ++f)
    scan(f, toks[f]);
  for (auto &[k, c] : calls) {
    classify(c);
    if (c.atLoad && c.verdict != Verdict::Allowed)
      c.why += " (used by a __setstate__ method: runs while loading)";
    r.verdict = std::max(r.verdict, c.verdict);
    if (c.verdict != Verdict::Allowed && !c.sites.empty())
      r.findings.push_back(
          {c.sites.front(),
           c.verdict == Verdict::Dangerous ? Severity::Error
                                           : Severity::Warning,
           c.name + ": " + c.why});
    r.calls.push_back(std::move(c));
  }
  std::stable_sort(r.calls.begin(), r.calls.end(),
                   [](const Call &a, const Call &b) {
                     return a.verdict > b.verdict;
                   });
  for (const Method &m : r.methods)
    if (m.name == "__setstate__")
      r.findings.push_back(
          {{m.file, m.line},
           Severity::Info,
           "__setstate__ of " + (m.cls.empty() ? "?" : m.cls) +
               ": runs while the model is loaded"});
  std::stable_sort(r.findings.begin(), r.findings.end(),
                   [](const CodeFinding &a, const CodeFinding &b) {
                     return a.severity > b.severity;
                   });
}

} // namespace

Report analyze(std::vector<CodeFile> files) {
  Report r;
  r.files = std::move(files);
  Analyzer(r).run();
  return r;
}

void printReport(const Report &r, raw_ostream &os, size_t maxItems) {
  auto where = [&](Site s) {
    return formatv("{0}:{1}", r.files[s.file].name, s.line).str();
  };
  os << "code files: " << r.files.size() << " (" << r.lines << " lines)\n";
  size_t shown = 0;
  for (const CodeFile &f : r.files) {
    if (shown++ == maxItems) {
      os << "  ... " << r.files.size() - maxItems << " more\n";
      break;
    }
    os << "  " << f.name << " (" << StringRef(f.text).count('\n')
       << " lines)\n";
  }
  os << "classes: " << r.classes.size() << ", functions: "
     << r.functions.size() << ", methods: " << r.methods.size() << "\n";
  unsigned setstate = 0;
  for (const Method &m : r.methods)
    if (m.name == "__setstate__") {
      if (!setstate++)
        os << "run while loading (__setstate__):\n";
      os << "  " << m.cls << ".__setstate__ at " << where({m.file, m.line})
         << "\n";
    }
  // Classes and functions of the archive itself, all defined: a count.
  unsigned own = 0;
  for (const Call &c : r.calls)
    own += (c.kind == "class" || c.kind == "function") &&
           c.verdict == Verdict::Allowed;
  os << "calls: " << r.calls.size() - own << " names";
  if (own)
    os << " (and " << own << " classes/functions of code/, all defined)";
  os << "\n";
  shown = 0;
  for (const Call &c : r.calls) {
    if ((c.kind == "class" || c.kind == "function") &&
        c.verdict == Verdict::Allowed)
      continue;
    if (shown++ == maxItems) {
      os << "  ... " << r.calls.size() - maxItems << " more\n";
      break;
    }
    os << formatv("  {0,-9} {1,-15} {2}  {3}x, first at {4}", verdictName(c.verdict),
                  c.kind, c.name, c.count, where(c.sites.front()));
    if (c.atLoad)
      os << " [at load]";
    if (c.verdict != Verdict::Allowed)
      os << "\n            " << c.why;
    os << "\n";
  }
  os << "verdict: " << verdictName(r.verdict) << "\n";
  if (!r.findings.empty()) {
    os << "findings: " << r.findings.size() << "\n";
    for (const CodeFinding &f : r.findings)
      os << "  " << where(f.at) << " " << severityName(f.severity) << ": "
         << f.message << "\n";
  }
}

} // namespace kraftwerk::ml::ts
