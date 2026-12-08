//===- Jinja.cpp - Chat template parser and lint --------------------------===//
//
// Lexer and recursive-descent parser after Jinja2's own (jinja2/lexer.py,
// jinja2/parser.py): the same operator precedence, filters and tests bind
// tighter than unary minus, tests take one bare argument. Nothing is
// rendered.
//
// AST conventions (Node::a):
//   Output: [expr]      If: [cond] body orelse (elif: an If in orelse)
//   For: [target, iter, filter?] body orelse, i = recursive
//   Set: [target, value]          SetBlock: [target, filter?] body
//   Macro: s = name, a = params (Name or Kwarg with a default), body
//   CallBlock: [call, params...] body      FilterBlock: [filter chain] body
//   Attr: [obj], s = name         Item: [obj, key]   Slice: [start, stop, step]
//   Call: [callee, args...] (Kwarg: s = name, [value]; StarArg: s = "*"/"**")
//   Filter: [operand?, args...], s = name   Test: [operand, args...], i = not
//   Unary: s = op, [x]   Binary: s = op, [l, r]   Cond: [then, cond, else?]
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/ML/Jinja.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringMap.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/SHA256.h"

#include <algorithm>
#include <map>
#include <optional>
#include <set>

using namespace llvm;

namespace kraftwerk::ml::jinja {

namespace {

using K = Node::K;

//===----------------------------------------------------------------------===//
// Lexer
//===----------------------------------------------------------------------===//

struct Tok {
  enum T : uint8_t { Name, Int, Float, Str, Op, End } t = End;
  std::string s;
  double num = 0;
  int64_t i = 0;
  unsigned line = 0, col = 0;
};

struct Seg {
  enum Kind : uint8_t { Data, Var, Tag } kind = Data;
  std::string text; // Data
  std::vector<Tok> toks;
  unsigned line = 0, col = 0;
  bool trimBefore = false, trimAfter = false;
};

void appendUtf8(std::string &out, uint32_t cp) {
  if (cp < 0x80) {
    out.push_back(char(cp));
  } else if (cp < 0x800) {
    out.push_back(char(0xC0 | (cp >> 6)));
    out.push_back(char(0x80 | (cp & 0x3F)));
  } else if (cp < 0x10000) {
    out.push_back(char(0xE0 | (cp >> 12)));
    out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(char(0x80 | (cp & 0x3F)));
  } else {
    out.push_back(char(0xF0 | (cp >> 18)));
    out.push_back(char(0x80 | ((cp >> 12) & 0x3F)));
    out.push_back(char(0x80 | ((cp >> 6) & 0x3F)));
    out.push_back(char(0x80 | (cp & 0x3F)));
  }
}

class Lexer {
public:
  Lexer(StringRef src, std::vector<Diag> &errors) : src(src), errors(errors) {}
  std::vector<Seg> run();

private:
  StringRef src;
  std::vector<Diag> &errors;
  size_t p = 0;
  unsigned line = 1, col = 1;

  void advance(size_t n) {
    for (size_t k = 0; k < n && p < src.size(); ++k, ++p) {
      if (src[p] == '\n') {
        ++line;
        col = 1;
      } else {
        ++col;
      }
    }
  }
  void error(unsigned l, unsigned c, std::string msg) {
    errors.push_back({l, c, Severity::Warning, std::move(msg)});
  }
  /// Tokens up to the closing delimiter; false if it is missing.
  bool tokens(char close, Seg &seg);
  bool readString(Tok &t);
};

bool Lexer::readString(Tok &t) {
  char q = src[p];
  advance(1);
  std::string out;
  while (p < src.size() && src[p] != q) {
    char c = src[p];
    if (c != '\\' || p + 1 >= src.size()) {
      out.push_back(c);
      advance(1);
      continue;
    }
    char e = src[p + 1];
    advance(2);
    auto hexN = [&](unsigned n) -> std::optional<uint32_t> {
      if (p + n > src.size())
        return std::nullopt;
      uint32_t v = 0;
      for (unsigned k = 0; k < n; ++k) {
        unsigned h;
        if (!to_integer(src.substr(p + k, 1), h, 16))
          return std::nullopt;
        v = v * 16 + h;
      }
      advance(n);
      return v;
    };
    switch (e) {
    case 'n': out.push_back('\n'); break;
    case 't': out.push_back('\t'); break;
    case 'r': out.push_back('\r'); break;
    case '0': out.push_back('\0'); break;
    case 'a': out.push_back('\a'); break;
    case 'b': out.push_back('\b'); break;
    case 'f': out.push_back('\f'); break;
    case 'v': out.push_back('\v'); break;
    case '\n': break;
    case 'x': case 'u': case 'U': {
      auto v = hexN(e == 'x' ? 2 : e == 'u' ? 4 : 8);
      if (v)
        appendUtf8(out, *v);
      else
        out += std::string("\\") + e;
      break;
    }
    default:
      // Unknown escapes keep their backslash (Python's unicode-escape).
      if (e != '\\' && e != '\'' && e != '"')
        out.push_back('\\');
      out.push_back(e);
    }
  }
  if (p >= src.size())
    return false;
  advance(1);
  t.t = Tok::Str;
  t.s = std::move(out);
  return true;
}

bool Lexer::tokens(char close, Seg &seg) {
  int depth = 0;
  while (true) {
    while (p < src.size() && isSpace(src[p]))
      advance(1);
    if (p >= src.size())
      return false;
    StringRef rest = src.substr(p);
    if (depth == 0) {
      for (const char *pre : {"-", "+", ""}) {
        std::string end = std::string(pre) + close + "}";
        if (rest.starts_with(end)) {
          seg.trimAfter = *pre == '-';
          advance(end.size());
          return true;
        }
      }
    }
    Tok t;
    t.line = line;
    t.col = col;
    char c = src[p];
    if (isAlpha(c) || c == '_' || uint8_t(c) >= 0x80) {
      size_t q = p;
      while (q < src.size() &&
             (isAlnum(src[q]) || src[q] == '_' || uint8_t(src[q]) >= 0x80))
        ++q;
      t.t = Tok::Name;
      t.s = src.substr(p, q - p).str();
      advance(q - p);
    } else if (isDigit(c)) {
      size_t q = p;
      while (q < src.size() && (isDigit(src[q]) || src[q] == '_'))
        ++q;
      bool isFloat = false;
      if (q + 1 < src.size() && src[q] == '.' && isDigit(src[q + 1])) {
        isFloat = true;
        ++q;
        while (q < src.size() && (isDigit(src[q]) || src[q] == '_'))
          ++q;
      }
      if (q < src.size() && (src[q] == 'e' || src[q] == 'E')) {
        size_t r = q + 1;
        if (r < src.size() && (src[r] == '+' || src[r] == '-'))
          ++r;
        if (r < src.size() && isDigit(src[r])) {
          isFloat = true;
          q = r;
          while (q < src.size() && isDigit(src[q]))
            ++q;
        }
      }
      std::string text;
      for (char d : src.substr(p, q - p))
        if (d != '_')
          text.push_back(d);
      if (isFloat) {
        t.t = Tok::Float;
        t.num = std::strtod(text.c_str(), nullptr);
      } else {
        t.t = Tok::Int;
        if (StringRef(text).getAsInteger(10, t.i))
          t.i = INT64_MAX; // too big: kept as the largest
      }
      t.s = text;
      advance(q - p);
    } else if (c == '\'' || c == '"') {
      if (!readString(t)) {
        error(t.line, t.col, "string literal not closed");
        return false;
      }
    } else {
      static const char *ops[] = {"**", "//", "==", "!=", "<=", ">=", "+",
                                  "-",  "*",  "/",  "%",  "~",  "<",  ">",
                                  "=",  "|",  ".",  ",",  ":",  "(",  ")",
                                  "[",  "]",  "{",  "}"};
      const char *op = nullptr;
      for (const char *o : ops)
        if (rest.starts_with(o)) {
          op = o;
          break;
        }
      if (!op) {
        error(line, col, formatv("unexpected character {0}",
                                 pyStrRepr(rest.take_front(1), 4)));
        advance(1);
        continue;
      }
      t.t = Tok::Op;
      t.s = op;
      advance(strlen(op));
      if (t.s == "(" || t.s == "[" || t.s == "{")
        ++depth;
      else if ((t.s == ")" || t.s == "]" || t.s == "}") && depth > 0)
        --depth;
    }
    seg.toks.push_back(std::move(t));
  }
}

std::vector<Seg> Lexer::run() {
  std::vector<Seg> segs;
  while (p < src.size()) {
    size_t q = p;
    while (q + 1 < src.size() &&
           !(src[q] == '{' &&
             (src[q + 1] == '{' || src[q + 1] == '%' || src[q + 1] == '#')))
      ++q;
    if (q + 1 >= src.size())
      q = src.size();
    if (q > p) {
      Seg d;
      d.kind = Seg::Data;
      d.line = line;
      d.col = col;
      d.text = src.substr(p, q - p).str();
      advance(q - p);
      segs.push_back(std::move(d));
    }
    if (p >= src.size())
      break;
    char kind = src[p + 1];
    unsigned sl = line, sc = col;
    advance(2);
    bool trimBefore = false;
    if (p < src.size() && (src[p] == '-' || src[p] == '+')) {
      trimBefore = src[p] == '-';
      advance(1);
    }
    if (kind == '#') {
      size_t e = src.find("#}", p);
      if (e == StringRef::npos) {
        error(sl, sc, "comment not closed");
        advance(src.size() - p);
        break;
      }
      bool trimAfter = e > p && src[e - 1] == '-';
      advance(e + 2 - p);
      if (trimBefore && !segs.empty() && segs.back().kind == Seg::Data)
        segs.back().text = StringRef(segs.back().text).rtrim().str();
      if (trimAfter) {
        Seg marker; // an empty tag-less segment carrying the trim
        marker.kind = Seg::Data;
        marker.trimAfter = true;
        segs.push_back(std::move(marker));
      }
      continue;
    }
    Seg s;
    s.kind = kind == '{' ? Seg::Var : Seg::Tag;
    s.line = sl;
    s.col = sc;
    s.trimBefore = trimBefore;
    if (!tokens(kind == '{' ? '}' : '%', s)) {
      error(sl, sc, kind == '{' ? "'{{' not closed" : "'{%' not closed");
      break;
    }
    // {% raw %} ... {% endraw %}: the text between, verbatim.
    if (s.kind == Seg::Tag && s.toks.size() == 1 && s.toks[0].t == Tok::Name &&
        s.toks[0].s == "raw") {
      size_t from = p;
      size_t at = from;
      bool found = false;
      while ((at = src.find("{%", at)) != StringRef::npos) {
        StringRef r = src.substr(at + 2);
        size_t skip = 2;
        if (r.starts_with("-") || r.starts_with("+"))
          r = r.drop_front(), ++skip;
        size_t ws = r.size() - r.ltrim().size();
        r = r.ltrim();
        if (r.starts_with("endraw")) {
          size_t close = src.find("%}", at);
          if (close == StringRef::npos)
            break;
          Seg d;
          d.kind = Seg::Data;
          d.line = line;
          d.col = col;
          d.text = src.substr(from, at - from).str();
          segs.push_back(std::move(d));
          advance(close + 2 - p);
          found = true;
          (void)ws;
          (void)skip;
          break;
        }
        at += 2;
      }
      if (!found) {
        error(sl, sc, "{% raw %} without {% endraw %}");
        advance(src.size() - p);
      }
      continue;
    }
    if (trimBefore && !segs.empty() && segs.back().kind == Seg::Data)
      segs.back().text = StringRef(segs.back().text).rtrim().str();
    segs.push_back(std::move(s));
  }
  // Trims after a tag (and trim_blocks: the newline after a block tag, as
  // chat template renderers set it).
  for (size_t k = 0; k + 1 < segs.size(); ++k) {
    if (segs[k + 1].kind != Seg::Data)
      continue;
    if (segs[k].trimAfter)
      segs[k + 1].text = StringRef(segs[k + 1].text).ltrim().str();
    else if (segs[k].kind == Seg::Tag && !segs[k + 1].text.empty() &&
             segs[k + 1].text[0] == '\n')
      segs[k + 1].text.erase(0, 1);
  }
  return segs;
}

//===----------------------------------------------------------------------===//
// Parser
//===----------------------------------------------------------------------===//

class Parser {
public:
  Parser(std::vector<Seg> segs, Template &t) : segs(std::move(segs)), t(t) {}
  void run() {
    std::string end;
    t.body = parseBody({}, end, 0, 0, "");
  }

private:
  std::vector<Seg> segs;
  Template &t;
  size_t si = 0;
  unsigned depth = 0;
  // The tag or expression being parsed.
  const std::vector<Tok> *tk = nullptr;
  size_t ti = 0;
  bool failed = false;
  Tok endTok;

  const Tok &peek(size_t k = 0) {
    if (failed || !tk || ti + k >= tk->size())
      return endTok;
    return (*tk)[ti + k];
  }
  bool atEnd() { return peek().t == Tok::End; }
  bool isOp(const Tok &x, StringRef s) { return x.t == Tok::Op && x.s == s; }
  bool isName(const Tok &x, StringRef s) {
    return x.t == Tok::Name && x.s == s;
  }
  bool acceptOp(StringRef s) {
    if (isOp(peek(), s)) {
      ++ti;
      return true;
    }
    return false;
  }
  bool acceptName(StringRef s) {
    if (isName(peek(), s)) {
      ++ti;
      return true;
    }
    return false;
  }
  void err(const Twine &msg) {
    if (failed)
      return;
    const Tok &x = peek();
    unsigned l = x.line, c = x.col;
    if (x.t == Tok::End && tk && !tk->empty()) {
      l = tk->back().line;
      c = tk->back().col;
    }
    t.errors.push_back({l, c, Severity::Warning, msg.str()});
    failed = true;
  }
  void expectOp(StringRef s) {
    if (!acceptOp(s))
      err("expected '" + s + "'" + describe());
  }
  std::string describe() {
    const Tok &x = peek();
    if (x.t == Tok::End)
      return " at the end of the tag";
    return ", found '" + x.s + "'";
  }
  NodeP mk(K k, const Tok &at) {
    auto n = std::make_unique<Node>();
    n->k = k;
    n->line = at.line;
    n->col = at.col;
    return n;
  }
  NodeP mk(K k) { return mk(k, peek()); }
  /// Sets n's height from its children; an error past kMaxNesting.
  bool tooDeep(Node &n) {
    unsigned h = 0;
    for (const NodeP &c : n.a)
      if (c)
        h = std::max(h, c->height);
    n.height = h + 1;
    if (n.height <= kMaxNesting)
      return false;
    err(formatv("expression nested more than {0} deep", kMaxNesting));
    return true;
  }
  /// Recursion guard for the recursive productions.
  unsigned rec = 0;
  struct Enter {
    Parser &p;
    explicit Enter(Parser &p) : p(p) {
      if (++p.rec > 4 * kMaxNesting) // three frames per level
        p.err(formatv("expression nested more than {0} deep", kMaxNesting));
    }
    ~Enter() { --p.rec; }
  };

  // Expressions.
  NodeP parseExpr(bool withCond = true);
  NodeP parseOr();
  NodeP parseAnd();
  NodeP parseNot();
  NodeP parseCompare();
  NodeP parseMath1();
  NodeP parseConcat();
  NodeP parseMath2();
  NodeP parsePow();
  NodeP parseUnary(bool withFilter = true);
  NodeP parsePrimary();
  NodeP parsePostfix(NodeP n);
  NodeP parseFilterExpr(NodeP n);
  NodeP parseFilter(NodeP operand);
  NodeP parseTest(NodeP operand);
  void parseCallArgs(Node &call);
  NodeP parseTuple(bool withCond = true);
  NodeP parseTarget(bool allowAttr);
  std::string dottedName();

  // Statements.
  std::vector<NodeP> parseBody(const std::set<std::string> &ends,
                               std::string &endFound, unsigned line,
                               unsigned col, StringRef opener);
  NodeP parseStatement(const Seg &seg);
  void finishTag() {
    if (!failed && !atEnd())
      err("unexpected '" + peek().s + "'");
  }
  void beginTag(const Seg &seg, size_t first) {
    tk = &seg.toks;
    ti = first;
    failed = false;
  }
};

NodeP Parser::parseExpr(bool withCond) {
  Enter guard(*this);
  if (failed)
    return mk(K::None);
  NodeP n = parseOr();
  if (withCond && isName(peek(), "if")) {
    auto c = mk(K::Cond);
    ++ti;
    NodeP cond = parseOr();
    NodeP other;
    if (acceptName("else"))
      other = parseExpr();
    c->a.push_back(std::move(n));
    c->a.push_back(std::move(cond));
    c->a.push_back(std::move(other));
    tooDeep(*c);
    return c;
  }
  return n;
}

NodeP Parser::parseOr() {
  NodeP l = parseAnd();
  while (isName(peek(), "or")) {
    auto b = mk(K::Binary);
    ++ti;
    b->s = "or";
    b->a.push_back(std::move(l));
    b->a.push_back(parseAnd());
    l = std::move(b);
    if (tooDeep(*l))
      break;
  }
  return l;
}

NodeP Parser::parseAnd() {
  NodeP l = parseNot();
  while (isName(peek(), "and")) {
    auto b = mk(K::Binary);
    ++ti;
    b->s = "and";
    b->a.push_back(std::move(l));
    b->a.push_back(parseNot());
    l = std::move(b);
    if (tooDeep(*l))
      break;
  }
  return l;
}

NodeP Parser::parseNot() {
  Enter guard(*this);
  if (failed)
    return mk(K::None);
  if (isName(peek(), "not")) {
    auto u = mk(K::Unary);
    ++ti;
    u->s = "not";
    u->a.push_back(parseNot());
    return u;
  }
  return parseCompare();
}

NodeP Parser::parseCompare() {
  NodeP l = parseMath1();
  while (true) {
    const Tok &x = peek();
    std::string op;
    if (x.t == Tok::Op &&
        (x.s == "==" || x.s == "!=" || x.s == "<" || x.s == ">" ||
         x.s == "<=" || x.s == ">=")) {
      op = x.s;
      ++ti;
    } else if (isName(x, "in")) {
      op = "in";
      ++ti;
    } else if (isName(x, "not") && isName(peek(1), "in")) {
      op = "not in";
      ti += 2;
    } else {
      break;
    }
    auto b = mk(K::Binary, x);
    b->s = op;
    b->a.push_back(std::move(l));
    b->a.push_back(parseMath1());
    l = std::move(b);
    if (tooDeep(*l))
      break;
  }
  return l;
}

#define KW_BINARY_LEVEL(NAME, NEXT, ...)                                       \
  NodeP Parser::NAME() {                                                       \
    NodeP l = NEXT();                                                          \
    while (true) {                                                             \
      const Tok &x = peek();                                                   \
      bool match = false;                                                      \
      for (const char *o : {__VA_ARGS__})                                      \
        match |= isOp(x, o);                                                   \
      if (!match)                                                              \
        break;                                                                 \
      auto b = mk(K::Binary, x);                                               \
      b->s = x.s;                                                              \
      ++ti;                                                                    \
      b->a.push_back(std::move(l));                                            \
      b->a.push_back(NEXT());                                                  \
      l = std::move(b);                                                        \
      if (tooDeep(*l))                                                         \
        break;                                                                 \
    }                                                                          \
    return l;                                                                  \
  }
KW_BINARY_LEVEL(parseMath1, parseConcat, "+", "-")
KW_BINARY_LEVEL(parseConcat, parseMath2, "~")
KW_BINARY_LEVEL(parseMath2, parsePow, "*", "/", "//", "%")
#undef KW_BINARY_LEVEL

NodeP Parser::parsePow() {
  NodeP l = parseUnary();
  while (isOp(peek(), "**")) {
    auto b = mk(K::Binary);
    ++ti;
    b->s = "**";
    b->a.push_back(std::move(l));
    b->a.push_back(parseUnary());
    l = std::move(b);
    if (tooDeep(*l))
      break;
  }
  return l;
}

NodeP Parser::parseUnary(bool withFilter) {
  Enter guard(*this);
  if (failed)
    return mk(K::None);
  NodeP n;
  if (isOp(peek(), "-") || isOp(peek(), "+")) {
    n = mk(K::Unary);
    n->s = peek().s;
    ++ti;
    n->a.push_back(parseUnary(false));
    tooDeep(*n);
  } else {
    n = parsePostfix(parsePrimary());
  }
  if (withFilter)
    n = parseFilterExpr(std::move(n));
  return n;
}

NodeP Parser::parsePrimary() {
  const Tok &x = peek();
  switch (x.t) {
  case Tok::Name: {
    ++ti;
    if (x.s == "true" || x.s == "false" || x.s == "True" || x.s == "False") {
      auto n = mk(K::Bool, x);
      n->i = x.s[0] == 't' || x.s[0] == 'T';
      return n;
    }
    if (x.s == "none" || x.s == "None")
      return mk(K::None, x);
    auto n = mk(K::Name, x);
    n->s = x.s;
    return n;
  }
  case Tok::Str: {
    auto n = mk(K::Str, x);
    while (peek().t == Tok::Str) {
      n->s += peek().s;
      ++ti;
    }
    return n;
  }
  case Tok::Int: {
    auto n = mk(K::Int, x);
    n->i = x.i;
    n->s = x.s;
    ++ti;
    return n;
  }
  case Tok::Float: {
    auto n = mk(K::Float, x);
    n->num = x.num;
    n->s = x.s;
    ++ti;
    return n;
  }
  case Tok::Op:
    if (x.s == "(") {
      ++ti;
      if (acceptOp(")"))
        return mk(K::Tuple, x);
      NodeP first = parseExpr();
      if (isOp(peek(), ",")) {
        auto tup = mk(K::Tuple, x);
        tup->a.push_back(std::move(first));
        while (acceptOp(",")) {
          if (isOp(peek(), ")"))
            break;
          tup->a.push_back(parseExpr());
        }
        expectOp(")");
        tooDeep(*tup);
        return tup;
      }
      expectOp(")");
      return first;
    }
    if (x.s == "[") {
      auto l = mk(K::List, x);
      ++ti;
      while (!failed && !isOp(peek(), "]")) {
        l->a.push_back(parseExpr());
        if (!acceptOp(","))
          break;
      }
      expectOp("]");
      tooDeep(*l);
      return l;
    }
    if (x.s == "{") {
      auto d = mk(K::Dict, x);
      ++ti;
      while (!failed && !isOp(peek(), "}")) {
        auto pr = mk(K::Pair);
        pr->a.push_back(parseExpr());
        expectOp(":");
        pr->a.push_back(parseExpr());
        d->a.push_back(std::move(pr));
        if (!acceptOp(","))
          break;
      }
      expectOp("}");
      for (NodeP &pr : d->a)
        tooDeep(*pr);
      tooDeep(*d);
      return d;
    }
    break;
  case Tok::End:
    break;
  }
  err("expected an expression" + describe());
  return mk(K::None);
}

NodeP Parser::parsePostfix(NodeP n) {
  while (!failed && !tooDeep(*n)) {
    const Tok &x = peek();
    if (isOp(x, ".")) {
      ++ti;
      const Tok &name = peek();
      if (name.t == Tok::Name) {
        auto a = mk(K::Attr, name);
        a->s = name.s;
        ++ti;
        a->a.push_back(std::move(n));
        n = std::move(a);
      } else if (name.t == Tok::Int) {
        auto it = mk(K::Item, name);
        auto key = mk(K::Int, name);
        key->i = name.i;
        ++ti;
        it->a.push_back(std::move(n));
        it->a.push_back(std::move(key));
        n = std::move(it);
      } else {
        err("expected an attribute name" + describe());
      }
    } else if (isOp(x, "[")) {
      auto it = mk(K::Item, x);
      ++ti;
      it->a.push_back(std::move(n));
      // One subscript or a slice.
      auto part = [&]() -> NodeP {
        if (isOp(peek(), ":") || isOp(peek(), "]"))
          return nullptr;
        return parseExpr();
      };
      NodeP first = part();
      if (isOp(peek(), ":")) {
        auto sl = mk(K::Slice, x);
        sl->a.push_back(std::move(first));
        ++ti;
        sl->a.push_back(part());
        if (acceptOp(":"))
          sl->a.push_back(part());
        else
          sl->a.push_back(nullptr);
        it->a.push_back(std::move(sl));
      } else {
        if (!first)
          err("empty subscript");
        it->a.push_back(std::move(first));
      }
      expectOp("]");
      n = std::move(it);
    } else if (isOp(x, "(")) {
      auto c = mk(K::Call, x);
      c->a.push_back(std::move(n));
      parseCallArgs(*c);
      n = std::move(c);
    } else {
      break;
    }
  }
  return n;
}

void Parser::parseCallArgs(Node &call) {
  expectOp("(");
  while (!failed && !isOp(peek(), ")")) {
    if (isOp(peek(), "*") || isOp(peek(), "**")) {
      auto s = mk(K::StarArg);
      s->s = peek().s;
      ++ti;
      s->a.push_back(parseExpr());
      call.a.push_back(std::move(s));
    } else if (peek().t == Tok::Name && isOp(peek(1), "=")) {
      auto kw = mk(K::Kwarg);
      kw->s = peek().s;
      ti += 2;
      kw->a.push_back(parseExpr());
      call.a.push_back(std::move(kw));
    } else {
      call.a.push_back(parseExpr());
    }
    if (!acceptOp(","))
      break;
  }
  expectOp(")");
}

std::string Parser::dottedName() {
  if (peek().t != Tok::Name) {
    err("expected a name" + describe());
    return "";
  }
  std::string n = peek().s;
  ++ti;
  while (isOp(peek(), ".") && peek(1).t == Tok::Name) {
    n += "." + peek(1).s;
    ti += 2;
  }
  return n;
}

NodeP Parser::parseFilter(NodeP operand) {
  auto f = mk(K::Filter);
  ++ti; // '|'
  f->s = dottedName();
  f->a.push_back(std::move(operand));
  if (isOp(peek(), "("))
    parseCallArgs(*f);
  return f;
}

NodeP Parser::parseTest(NodeP operand) {
  auto t2 = mk(K::Test);
  ++ti; // 'is'
  t2->i = acceptName("not");
  t2->s = dottedName();
  t2->a.push_back(std::move(operand));
  const Tok &x = peek();
  if (isOp(x, "(")) {
    parseCallArgs(*t2);
  } else if ((x.t == Tok::Name || x.t == Tok::Str || x.t == Tok::Int ||
              x.t == Tok::Float || isOp(x, "(") || isOp(x, "[") ||
              isOp(x, "{")) &&
             !isName(x, "else") && !isName(x, "or") && !isName(x, "and")) {
    t2->a.push_back(parsePostfix(parsePrimary()));
  }
  return t2;
}

NodeP Parser::parseFilterExpr(NodeP n) {
  while (!failed && !tooDeep(*n)) {
    if (isOp(peek(), "|"))
      n = parseFilter(std::move(n));
    else if (isName(peek(), "is"))
      n = parseTest(std::move(n));
    else if (isOp(peek(), "(")) {
      auto c = mk(K::Call);
      c->a.push_back(std::move(n));
      parseCallArgs(*c);
      n = std::move(c);
    } else
      break;
  }
  return n;
}

NodeP Parser::parseTuple(bool withCond) {
  const Tok &start = peek();
  NodeP first = parseExpr(withCond);
  if (!isOp(peek(), ","))
    return first;
  auto tup = mk(K::Tuple, start);
  tup->a.push_back(std::move(first));
  while (acceptOp(",")) {
    if (atEnd() || isName(peek(), "if") || isName(peek(), "recursive"))
      break;
    tup->a.push_back(parseExpr(withCond));
  }
  return tup;
}

NodeP Parser::parseTarget(bool allowAttr) {
  auto one = [&]() -> NodeP {
    if (acceptOp("(")) {
      NodeP inner = parseTarget(allowAttr);
      expectOp(")");
      return inner;
    }
    if (peek().t != Tok::Name) {
      err("expected a name to assign" + describe());
      return mk(K::None);
    }
    auto n = mk(K::Name);
    n->s = peek().s;
    ++ti;
    if (allowAttr && isOp(peek(), ".") && peek(1).t == Tok::Name) {
      auto a = mk(K::Attr, peek(1));
      a->s = peek(1).s;
      ti += 2;
      a->a.push_back(std::move(n));
      return a;
    }
    return n;
  };
  const Tok &start = peek();
  NodeP first = one();
  if (!isOp(peek(), ","))
    return first;
  auto tup = mk(K::Tuple, start);
  tup->a.push_back(std::move(first));
  while (acceptOp(",") && peek().t == Tok::Name)
    tup->a.push_back(one());
  return tup;
}

std::vector<NodeP> Parser::parseBody(const std::set<std::string> &ends,
                                     std::string &endFound, unsigned line,
                                     unsigned col, StringRef opener) {
  std::vector<NodeP> out;
  ++depth;
  t.maxDepth = std::max(t.maxDepth, depth - 1);
  while (si < segs.size()) {
    const Seg &seg = segs[si];
    if (seg.kind == Seg::Data) {
      ++si;
      if (seg.text.empty())
        continue;
      auto n = std::make_unique<Node>();
      n->k = K::Data;
      n->s = seg.text;
      n->line = seg.line;
      n->col = seg.col;
      out.push_back(std::move(n));
      continue;
    }
    if (seg.kind == Seg::Var) {
      ++si;
      beginTag(seg, 0);
      auto o = std::make_unique<Node>();
      o->k = K::Output;
      o->line = seg.line;
      o->col = seg.col;
      if (seg.toks.empty())
        err("empty '{{ }}'");
      else
        o->a.push_back(parseTuple());
      finishTag();
      out.push_back(std::move(o));
      continue;
    }
    // A tag.
    if (seg.toks.empty() || seg.toks[0].t != Tok::Name) {
      ++si;
      t.errors.push_back({seg.line, seg.col, Severity::Warning,
                          "tag without a statement name"});
      continue;
    }
    const std::string &name = seg.toks[0].s;
    if (ends.count(name)) {
      ++si;
      beginTag(seg, 1);
      endFound = name;
      --depth;
      return out;
    }
    ++si;
    if (NodeP n = parseStatement(seg))
      out.push_back(std::move(n));
  }
  if (!ends.empty())
    t.errors.push_back({line, col, Severity::Warning,
                        "{% " + opener.str() + " %} is not closed"});
  endFound.clear();
  --depth;
  return out;
}

NodeP Parser::parseStatement(const Seg &seg) {
  const std::string name = seg.toks[0].s;
  beginTag(seg, 1);
  if (depth > kMaxNesting) {
    err(formatv("statements nested more than {0} deep", kMaxNesting));
    return nullptr;
  }
  const Tok &at = seg.toks[0];
  std::string end;
  auto body = [&](std::initializer_list<const char *> ends) {
    std::set<std::string> e(ends.begin(), ends.end());
    return parseBody(e, end, seg.line, seg.col, name);
  };
  if (name == "if") {
    auto n = mk(K::If, at);
    n->a.push_back(parseExpr(false));
    finishTag();
    n->body = body({"elif", "else", "endif"});
    Node *cur = n.get();
    while (end == "elif") {
      auto e = mk(K::If, peek());
      e->a.push_back(parseExpr(false));
      finishTag();
      e->body = body({"elif", "else", "endif"});
      Node *next = e.get();
      cur->orelse.push_back(std::move(e));
      cur = next;
    }
    if (end == "else") {
      finishTag();
      cur->orelse = body({"endif"});
    }
    finishTag();
    return n;
  }
  if (name == "for") {
    auto n = mk(K::For, at);
    n->a.push_back(parseTarget(false));
    if (!acceptName("in"))
      err("expected 'in'" + describe());
    n->a.push_back(parseTuple(false));
    if (acceptName("if"))
      n->a.push_back(parseExpr());
    else
      n->a.push_back(nullptr);
    n->i = acceptName("recursive");
    finishTag();
    n->body = body({"else", "endfor"});
    if (end == "else") {
      finishTag();
      n->orelse = body({"endfor"});
    }
    finishTag();
    return n;
  }
  if (name == "set") {
    NodeP target = parseTarget(true);
    if (acceptOp("=")) {
      auto n = mk(K::Set, at);
      n->a.push_back(std::move(target));
      n->a.push_back(parseTuple());
      finishTag();
      return n;
    }
    auto n = mk(K::SetBlock, at);
    n->a.push_back(std::move(target));
    if (isOp(peek(), "|")) {
      NodeP f;
      while (isOp(peek(), "|") && !failed) {
        f = parseFilter(std::move(f));
        if (tooDeep(*f))
          break;
      }
      n->a.push_back(std::move(f));
    }
    finishTag();
    n->body = body({"endset"});
    finishTag();
    return n;
  }
  if (name == "macro") {
    auto n = mk(K::Macro, at);
    if (peek().t == Tok::Name) {
      n->s = peek().s;
      ++ti;
    } else {
      err("expected a macro name" + describe());
    }
    expectOp("(");
    while (!failed && !isOp(peek(), ")")) {
      if (peek().t != Tok::Name) {
        err("expected a parameter name" + describe());
        break;
      }
      auto pn = mk(K::Name);
      pn->s = peek().s;
      ++ti;
      if (acceptOp("=")) {
        auto kw = mk(K::Kwarg);
        kw->s = pn->s;
        kw->a.push_back(parseExpr());
        n->a.push_back(std::move(kw));
      } else {
        n->a.push_back(std::move(pn));
      }
      if (!acceptOp(","))
        break;
    }
    expectOp(")");
    finishTag();
    n->body = body({"endmacro"});
    finishTag();
    return n;
  }
  if (name == "call") {
    auto n = mk(K::CallBlock, at);
    std::vector<NodeP> params;
    if (isOp(peek(), "(")) {
      ++ti;
      while (!failed && !isOp(peek(), ")")) {
        if (peek().t != Tok::Name) {
          err("expected a parameter name" + describe());
          break;
        }
        auto pn = mk(K::Name);
        pn->s = peek().s;
        ++ti;
        if (acceptOp("="))
          parseExpr();
        params.push_back(std::move(pn));
        if (!acceptOp(","))
          break;
      }
      expectOp(")");
    }
    n->a.push_back(parseExpr());
    for (NodeP &p : params)
      n->a.push_back(std::move(p));
    finishTag();
    n->body = body({"endcall"});
    finishTag();
    return n;
  }
  if (name == "filter") {
    auto n = mk(K::FilterBlock, at);
    NodeP f;
    // {% filter upper | trim %}: a chain without operand.
    do {
      auto one = mk(K::Filter);
      one->s = dottedName();
      one->a.push_back(std::move(f));
      if (isOp(peek(), "("))
        parseCallArgs(*one);
      f = std::move(one);
    } while (!tooDeep(*f) && acceptOp("|"));
    n->a.push_back(std::move(f));
    finishTag();
    n->body = body({"endfilter"});
    finishTag();
    return n;
  }
  if (name == "break" || name == "continue") {
    finishTag();
    return mk(name == "break" ? K::Break : K::Continue, at);
  }
  if (name == "do") {
    auto n = mk(K::Do, at);
    n->a.push_back(parseTuple());
    finishTag();
    return n;
  }
  if (name == "generation" || name == "autoescape" || name == "with") {
    // generation: Hugging Face's marker for assistant text; with: local
    // assignments (parsed for the lint, then a body).
    auto n = mk(K::Generation, at);
    n->s = name;
    if (name == "with") {
      while (!failed && peek().t == Tok::Name) {
        auto set = mk(K::Set);
        set->a.push_back(parseTarget(false));
        expectOp("=");
        set->a.push_back(parseExpr());
        n->a.push_back(std::move(set));
        if (!acceptOp(","))
          break;
      }
    } else if (name == "autoescape") {
      n->a.push_back(parseExpr());
    }
    finishTag();
    n->body = body({("end" + name).c_str()});
    finishTag();
    return n;
  }
  if (name == "block") {
    auto n = mk(K::Block, at);
    if (peek().t == Tok::Name) {
      n->s = peek().s;
      ++ti;
    }
    acceptName("scoped");
    acceptName("required");
    finishTag();
    n->body = body({"endblock"});
    return n;
  }
  if (name == "include" || name == "import" || name == "from" ||
      name == "extends") {
    auto n = mk(K::Load, at);
    n->s = name;
    if (!atEnd())
      n->a.push_back(parseExpr());
    // The rest ("as name", "import a, b", "ignore missing") is not needed.
    return n;
  }
  if (StringRef(name).starts_with("end") || name == "else" || name == "elif")
    t.errors.push_back({seg.line, seg.col, Severity::Warning,
                        "{% " + name + " %} without an opening tag"});
  else
    t.errors.push_back({seg.line, seg.col, Severity::Warning,
                        "{% " + name + " %} is not a known statement: not "
                                       "parsed"});
  return nullptr;
}

//===----------------------------------------------------------------------===//
// Lint
//===----------------------------------------------------------------------===//

bool isDunder(StringRef s) {
  return s.size() > 4 && s.starts_with("__") && s.ends_with("__");
}

/// A dunder-looking token inside a string ("__class__").
std::string dunderIn(StringRef s) {
  for (size_t p = s.find("__"); p != StringRef::npos; p = s.find("__", p + 1)) {
    size_t q = p + 2;
    while (q < s.size() && (isAlnum(s[q]) || s[q] == '_'))
      ++q;
    StringRef w = s.slice(p, q);
    // Trim to the shortest __x__ form.
    while (w.size() > 4 && w.ends_with("___"))
      w = w.drop_back();
    if (isDunder(w) && w.drop_front(2).drop_back(2).find_first_not_of('_') !=
                           StringRef::npos)
      return w.str();
  }
  return "";
}

struct Folded {
  bool ok = false;
  std::string v;
  bool combined = false; // built from more than one literal
};

constexpr size_t kFoldMax = 4096;

class Linter {
public:
  LintReport &r;
  explicit Linter(LintReport &r) : r(r) {}

  void stmts(const std::vector<NodeP> &body, bool conditional);
  void flush();

private:
  std::string run;
  unsigned runLine = 0;
  bool runConditional = false;

  void add(const Node &n, Severity s, std::string msg) {
    r.findings.push_back({n.line, n.col, s, std::move(msg)});
  }
  void text(StringRef s, unsigned line, bool conditional) {
    if (run.empty()) {
      runLine = line;
      runConditional = conditional;
    }
    run += s.str();
  }
  void flushImpl() {
    std::string t = StringRef(run).trim().str();
    unsigned words = 0;
    bool inWord = false;
    for (char c : t) {
      bool letter = isAlpha(c);
      if (letter && !inWord)
        ++words;
      inWord = letter;
    }
    if (words >= 6)
      r.emitted.push_back({runLine, runConditional, t});
    run.clear();
  }
  Folded fold(const Node *n);
  void expr(const Node *n);
  void checkAttributeName(const Node &at, const Node *nameExpr,
                          StringRef what);
};

Folded Linter::fold(const Node *n) {
  Folded f;
  if (!n)
    return f;
  auto both = [&](const Node *a, const Node *b, Folded &x, Folded &y) {
    x = fold(a);
    y = fold(b);
    return x.ok && y.ok;
  };
  switch (n->k) {
  case K::Str:
    f.ok = true;
    f.v = n->s;
    return f;
  case K::Int:
    f.ok = true;
    f.v = std::to_string(n->i);
    return f;
  case K::Binary: {
    Folded x, y;
    if ((n->s == "~" || n->s == "+") &&
        both(n->a[0].get(), n->a[1].get(), x, y) &&
        (n->s == "~" || (n->a[0]->k != K::Int && n->a[1]->k != K::Int))) {
      f.ok = true;
      f.v = (x.v + y.v).substr(0, kFoldMax);
      f.combined = true;
    } else if (n->s == "*" && n->a[0] && n->a[1]) {
      const Node *s = n->a[0]->k == K::Int ? n->a[1].get() : n->a[0].get();
      const Node *c = n->a[0]->k == K::Int ? n->a[0].get() : n->a[1].get();
      Folded x2 = fold(s);
      if (c->k == K::Int && x2.ok && s->k != K::Int && c->i >= 0) {
        f.ok = true;
        for (int64_t k = 0; k < c->i && f.v.size() < kFoldMax; ++k)
          f.v += x2.v;
        f.combined = true;
      }
    }
    return f;
  }
  case K::Item:
    // s[::-1]
    if (n->a.size() == 2 && n->a[1] && n->a[1]->k == K::Slice) {
      const Node &sl = *n->a[1];
      Folded x = fold(n->a[0].get());
      if (x.ok && !sl.a[0] && !sl.a[1] && sl.a[2] && sl.a[2]->k == K::Unary &&
          sl.a[2]->s == "-" && sl.a[2]->a[0]->k == K::Int &&
          sl.a[2]->a[0]->i == 1) {
        f.ok = true;
        f.v = std::string(x.v.rbegin(), x.v.rend());
        f.combined = true;
      }
    }
    return f;
  case K::Filter:
  case K::Call: {
    // Filters on a folded operand, and str methods: join, replace, upper,
    // lower, format.
    std::string name;
    const Node *operand = nullptr;
    std::vector<const Node *> args;
    if (n->k == K::Filter) {
      name = n->s;
      operand = n->a.empty() ? nullptr : n->a[0].get();
      for (size_t k = 1; k < n->a.size(); ++k)
        args.push_back(n->a[k].get());
    } else if (!n->a.empty() && n->a[0] && n->a[0]->k == K::Attr) {
      name = n->a[0]->s;
      operand = n->a[0]->a[0].get();
      for (size_t k = 1; k < n->a.size(); ++k)
        args.push_back(n->a[k].get());
      if (name == "join" && args.size() == 1) {
        // sep.join(list)
        Folded sep = fold(operand);
        const Node *list = args[0];
        if (sep.ok && list && (list->k == K::List || list->k == K::Tuple)) {
          f.ok = true;
          f.combined = true;
          for (size_t k = 0; k < list->a.size(); ++k) {
            Folded e = fold(list->a[k].get());
            if (!e.ok)
              return Folded{};
            f.v += (k ? sep.v : "") + e.v;
          }
          f.v = f.v.substr(0, kFoldMax);
        }
        return f;
      }
    } else {
      return f;
    }
    if (name == "join" && operand &&
        (operand->k == K::List || operand->k == K::Tuple)) {
      Folded sep;
      sep.ok = true;
      if (!args.empty())
        sep = fold(args[0]);
      if (!sep.ok)
        return f;
      f.ok = true;
      f.combined = true;
      for (size_t k = 0; k < operand->a.size(); ++k) {
        Folded e = fold(operand->a[k].get());
        if (!e.ok)
          return Folded{};
        f.v += (k ? sep.v : "") + e.v;
      }
      f.v = f.v.substr(0, kFoldMax);
      return f;
    }
    Folded x = fold(operand);
    if (!x.ok)
      return f;
    f.combined = true;
    if (name == "reverse") {
      f.ok = true;
      f.v = std::string(x.v.rbegin(), x.v.rend());
    } else if (name == "lower" || name == "upper") {
      f.ok = true;
      f.v = name == "lower" ? StringRef(x.v).lower() : StringRef(x.v).upper();
    } else if (name == "string" || name == "trim" || name == "strip") {
      f.ok = true;
      f.v = name == "string" ? x.v : StringRef(x.v).trim().str();
      f.combined = x.combined;
    } else if (name == "replace" && args.size() >= 2) {
      Folded a = fold(args[0]), b = fold(args[1]);
      if (a.ok && b.ok && !a.v.empty()) {
        f.ok = true;
        std::string s = x.v;
        for (size_t p = s.find(a.v); p != std::string::npos && s.size() < kFoldMax;
             p = s.find(a.v, p + b.v.size()))
          s.replace(p, a.v.size(), b.v);
        f.v = s.substr(0, kFoldMax);
      }
    } else if (name == "format") {
      // "%s" (the format filter) and "{}" (str.format) placeholders.
      std::vector<std::string> vals;
      for (const Node *a : args) {
        Folded e = fold(a);
        if (!e.ok)
          return Folded{};
        vals.push_back(e.v);
      }
      std::string s = x.v, out;
      size_t vi = 0;
      for (size_t p = 0; p < s.size(); ++p) {
        if (n->k == K::Filter && s.compare(p, 2, "%s") == 0 &&
            vi < vals.size()) {
          out += vals[vi++];
          ++p;
        } else if (n->k == K::Call && s.compare(p, 2, "{}") == 0 &&
                   vi < vals.size()) {
          out += vals[vi++];
          ++p;
        } else {
          out.push_back(s[p]);
        }
      }
      f.ok = true;
      f.v = out.substr(0, kFoldMax);
    }
    return f;
  }
  default:
    return f;
  }
}

void Linter::checkAttributeName(const Node &at, const Node *nameExpr,
                                StringRef what) {
  Folded f = fold(nameExpr);
  if (!f.ok) {
    add(at, Severity::Warning,
        what.str() + " with a computed attribute name");
    return;
  }
  SmallVector<StringRef, 4> parts;
  StringRef(f.v).split(parts, '.');
  for (StringRef p : parts)
    if (isDunder(p)) {
      add(at, Severity::Error,
          what.str() + " reaches the dunder attribute " + p.str());
      return;
    }
}

void Linter::expr(const Node *n) {
  if (!n)
    return;
  switch (n->k) {
  case K::Attr:
    if (isDunder(n->s))
      add(*n, Severity::Error,
          "access to the dunder attribute " + n->s +
              " (the way out of the template sandbox)");
    else if (StringRef(n->s).starts_with("_"))
      add(*n, Severity::Warning,
          "access to the private attribute " + n->s +
              " (Jinja's sandbox refuses it, other engines may not)");
    break;
  case K::Item:
    if (n->a.size() == 2 && n->a[1] && n->a[1]->k != K::Slice) {
      Folded f = fold(n->a[1].get());
      if (f.ok && isDunder(f.v))
        add(*n, Severity::Error,
            "subscript reaches the dunder attribute " + f.v);
      else if (f.ok && n->a[1]->k != K::Int && StringRef(f.v).starts_with("_"))
        add(*n, Severity::Warning, "subscript with a private name " + f.v);
    }
    break;
  case K::Name: {
    static const std::set<std::string> gadgets = {
        "self", "cycler", "joiner", "lipsum", "config", "request",
        "url_for", "get_flashed_messages"};
    if (gadgets.count(n->s))
      add(*n, Severity::Warning,
          "uses " + n->s +
              ", an object known as a sandbox-escape gadget; chat templates "
              "have no need for it");
    break;
  }
  case K::Str: {
    std::string d = dunderIn(n->s);
    if (!d.empty())
      add(*n, Severity::Warning, "string names the dunder " + d);
    break;
  }
  case K::Filter: {
    const std::string &f = n->s;
    auto kwarg = [&](StringRef k) -> const Node * {
      for (size_t i = 1; i < n->a.size(); ++i)
        if (n->a[i] && n->a[i]->k == K::Kwarg && n->a[i]->s == k)
          return n->a[i]->a[0].get();
      return nullptr;
    };
    auto positional = [&](size_t idx) -> const Node * {
      size_t seen = 0;
      for (size_t i = 1; i < n->a.size(); ++i)
        if (n->a[i] && n->a[i]->k != K::Kwarg && n->a[i]->k != K::StarArg) {
          if (seen++ == idx)
            return n->a[i].get();
        }
      return nullptr;
    };
    if (f == "attr") {
      const Node *a = positional(0);
      Folded fa = fold(a);
      if (fa.ok && !isDunder(fa.v))
        add(*n, Severity::Warning,
            "the attr filter reads attribute " + pyStrRepr(fa.v, 40) +
                " (chat templates do not need it)");
      else
        checkAttributeName(*n, a, "the attr filter");
    } else if (f == "map" || f == "sort" || f == "unique" || f == "min" ||
               f == "max" || f == "sum" || f == "groupby" ||
               f == "selectattr" || f == "rejectattr") {
      const Node *a = kwarg("attribute");
      if (!a && (f == "selectattr" || f == "rejectattr" || f == "groupby"))
        a = positional(0);
      if (a)
        checkAttributeName(*n, a, "the " + f + " filter");
    } else if (f == "format") {
      Folded fmt = fold(n->a.empty() ? nullptr : n->a[0].get());
      if (fmt.ok && StringRef(fmt.v).contains("{") &&
          (StringRef(fmt.v).contains(".") || StringRef(fmt.v).contains("[")))
        add(*n, Severity::Warning,
            "format string with field access: " + pyStrRepr(fmt.v, 60));
    }
    break;
  }
  case K::Call:
    if (!n->a.empty() && n->a[0] && n->a[0]->k == K::Attr &&
        (n->a[0]->s == "format" || n->a[0]->s == "format_map")) {
      Folded fmt = fold(n->a[0]->a[0].get());
      if (fmt.ok && StringRef(fmt.v).contains("{") &&
          (StringRef(fmt.v).contains(".") || StringRef(fmt.v).contains("[")))
        add(*n, Severity::Error,
            "str.format with attribute access in the format string: " +
                pyStrRepr(fmt.v, 60));
    }
    break;
  default:
    break;
  }
  // Names built from pieces ('__cla' ~ 'ss__', ['_', '_class__']|join).
  if (n->k == K::Binary || n->k == K::Filter || n->k == K::Call ||
      n->k == K::Item) {
    Folded f = fold(n);
    if (f.ok && f.combined) {
      std::string d = dunderIn(f.v);
      if (!d.empty())
        add(*n, Severity::Error, "dunder name built from pieces: " + d);
    }
  }
  for (const NodeP &c : n->a)
    expr(c.get());
}

void Linter::flush() { flushImpl(); }

void Linter::stmts(const std::vector<NodeP> &body, bool conditional) {
  for (const NodeP &np : body) {
    const Node &n = *np;
    switch (n.k) {
    case K::Data:
      text(n.s, n.line, conditional);
      continue;
    case K::Output:
      if (!n.a.empty() && n.a[0] && n.a[0]->k == K::Str) {
        text(n.a[0]->s, n.line, conditional);
        expr(n.a[0].get());
        continue;
      }
      flush();
      for (const NodeP &c : n.a)
        expr(c.get());
      continue;
    case K::Load:
      add(n, Severity::Warning,
          "{% " + n.s + " %} loads another template (a chat template has "
                        "none to load)");
      break;
    case K::Macro:
      for (const NodeP &c : n.a)
        expr(c.get());
      flush();
      stmts(n.body, true);
      flush();
      continue;
    default:
      break;
    }
    flush();
    for (const NodeP &c : n.a)
      expr(c.get());
    bool cond = conditional || n.k == K::If || n.k == K::For;
    stmts(n.body, cond);
    flush();
    stmts(n.orelse, cond);
    flush();
  }
}

StringMap<std::string> &knownTable() {
  // Hashes only (no template text is copied). Empty until filled from real
  // templates; see docs/ml-models-design.md.
  static StringMap<std::string> t;
  return t;
}

void dumpNode(const Node &n, unsigned indent, raw_ostream &os) {
  static const char *names[] = {
      "Data",   "Output", "If",     "For",    "Set",      "SetBlock",
      "Macro",  "CallBlock", "FilterBlock", "Break", "Continue", "Do",
      "Generation", "Block", "Load", "Name", "Str", "Int", "Float", "Bool",
      "None", "List", "Tuple", "Dict", "Pair", "Attr", "Item", "Slice",
      "Call", "Kwarg", "StarArg", "Filter", "Test", "Unary", "Binary",
      "Cond"};
  os.indent(indent) << names[unsigned(n.k)];
  if (n.k == K::Str || n.k == K::Data)
    os << " " << pyStrRepr(n.s, 60);
  else if (!n.s.empty())
    os << " " << n.s;
  if (n.k == K::Int || n.k == K::Bool || (n.k == K::Test && n.i))
    os << " " << n.i;
  os << "\n";
  for (const NodeP &c : n.a) {
    if (c)
      dumpNode(*c, indent + 2, os);
    else
      os.indent(indent + 2) << "-\n";
  }
  if (!n.body.empty()) {
    os.indent(indent + 1) << "body:\n";
    for (const NodeP &c : n.body)
      dumpNode(*c, indent + 2, os);
  }
  if (!n.orelse.empty()) {
    os.indent(indent + 1) << "else:\n";
    for (const NodeP &c : n.orelse)
      dumpNode(*c, indent + 2, os);
  }
}

} // namespace

Template parse(StringRef source) {
  Template t;
  Lexer lx(source, t.errors);
  std::vector<Seg> segs = lx.run();
  Parser(std::move(segs), t).run();
  return t;
}

bool loadKnownTemplates(StringRef path, std::string &error) {
  auto buf = MemoryBuffer::getFile(path);
  if (!buf) {
    error = buf.getError().message();
    return false;
  }
  SmallVector<StringRef, 64> lines;
  (*buf)->getBuffer().split(lines, '\n', -1, false);
  for (StringRef l : lines) {
    l = l.trim();
    if (l.empty() || l.starts_with("#"))
      continue;
    auto [hash, name] = l.split(' ');
    if (hash.size() == 64)
      knownTable()[hash.lower()] = name.trim().str();
  }
  return true;
}

std::string knownTemplateName(StringRef sha256Hex) {
  auto it = knownTable().find(sha256Hex.lower());
  return it == knownTable().end() ? "" : it->second;
}

LintReport lint(StringRef source) {
  LintReport r;
  r.length = source.size();
  auto digest = SHA256::hash(arrayRefFromStringRef(source));
  r.sha256 = toHex(digest, /*LowerCase=*/true);
  r.knownAs = knownTemplateName(r.sha256);
  Template t = parse(source);
  r.parsed = t.errors.empty();
  r.maxDepth = t.maxDepth;
  r.findings = t.errors;
  Linter l(r);
  l.stmts(t.body, false);
  l.flush(); // the last text run
  if (source.size() > 64 * 1024)
    r.findings.push_back({1, 1, Severity::Warning,
                          formatv("very long template ({0} bytes)",
                                  source.size())});
  if (t.maxDepth > 32)
    r.findings.push_back({1, 1, Severity::Warning,
                          formatv("statements nested {0} deep", t.maxDepth)});
  std::stable_sort(r.findings.begin(), r.findings.end(),
                   [](const Diag &a, const Diag &b) {
                     return std::tie(a.line, a.col) < std::tie(b.line, b.col);
                   });
  r.verdict = Verdict::Allowed;
  for (const Diag &d : r.findings) {
    if (d.severity == Severity::Error)
      r.verdict = Verdict::Dangerous;
    else if (d.severity == Severity::Warning && r.verdict < Verdict::Unknown)
      r.verdict = Verdict::Unknown;
  }
  return r;
}

void printLint(const LintReport &r, raw_ostream &os) {
  os << "template: " << r.length << " bytes, sha256 " << r.sha256 << "\n";
  os << "known: " << (r.knownAs.empty() ? "no match" : r.knownAs) << "\n";
  os << "parsed: " << (r.parsed ? "yes" : "with errors")
     << ", nesting depth " << r.maxDepth << "\n";
  os << "verdict: " << verdictName(r.verdict) << "\n";
  for (const Diag &d : r.findings)
    os << formatv("  {0}:{1} {2}: {3}\n", d.line, d.col,
                  severityName(d.severity), d.message);
  if (!r.emitted.empty()) {
    os << "text it emits:\n";
    for (auto &[line, cond, text] : r.emitted)
      os << formatv("  line {0}{1}: {2}\n", line,
                    cond ? " (conditional)" : " (always)",
                    pyStrRepr(text, 200));
  }
}

void dumpTemplate(const Template &t, raw_ostream &os) {
  for (const NodeP &n : t.body)
    dumpNode(*n, 0, os);
  for (const Diag &d : t.errors)
    os << formatv("error {0}:{1}: {2}\n", d.line, d.col, d.message);
}

} // namespace kraftwerk::ml::jinja
