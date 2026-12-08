//===- VarNames.cpp - User names for pseudo C variables -------------------===//
//
// See VarNames.h.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/VarNames.h"

#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringExtras.h"

#include <algorithm>
#include <cctype>
#include <optional>
#include <tuple>
#include <set>

using namespace llvm;
using namespace kraftwerk::service;

namespace {

bool identStart(char c) { return std::isalpha((unsigned char)c) || c == '_'; }
bool identChar(char c) { return std::isalnum((unsigned char)c) || c == '_'; }

/// Where the main function starts: the last line at column 0 that opens a
/// body ("T name(...) {"); helpers come before it.
size_t mainStart(StringRef text) {
  size_t best = StringRef::npos, pos = 0;
  while (pos < text.size()) {
    size_t eol = text.find('\n', pos);
    StringRef line = text.slice(pos, eol == StringRef::npos ? text.size() : eol);
    StringRef t = line.rtrim();
    if (!line.empty() && identStart(line[0]) && t.ends_with("{") && t.contains('(') &&
        !t.starts_with("struct ") && !t.starts_with("typedef "))
      best = pos;
    if (eol == StringRef::npos)
      break;
    pos = eol + 1;
  }
  return best;
}

/// The last identifier of a declarator ("uint8_t *p", "uint8_t buf[16]").
StringRef declName(StringRef d) {
  d = d.trim();
  if (size_t b = d.find('['); b != StringRef::npos)
    d = d.take_front(b).rtrim();
  size_t e = d.size();
  size_t s = e;
  while (s > 0 && identChar(d[s - 1]))
    --s;
  StringRef n = d.slice(s, e);
  return isCIdentifier(n) ? n : StringRef();
}

} // namespace

bool kraftwerk::service::isCIdentifier(StringRef s) {
  if (s.empty() || !identStart(s[0]))
    return false;
  for (char c : s)
    if (!identChar(c))
      return false;
  return true;
}

bool kraftwerk::service::isCReserved(StringRef s) {
  static const std::set<std::string> kw = {
      "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum",
      "extern", "float", "for", "goto", "if", "inline", "int", "long", "register", "restrict", "return",
      "short", "signed", "sizeof", "static", "struct", "switch", "typedef", "union", "unsigned", "void",
      "volatile", "while", "bool", "true", "false", "NULL", "_Bool", "__int128", "int8_t", "int16_t",
      "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "uintptr_t",
      "intptr_t", "c", "UNSUPPORTED", "UNSUPPORTED_TYPE"};
  return kw.count(s.str()) > 0;
}

std::vector<std::string> kraftwerk::service::pseudoVariables(StringRef text) {
  std::vector<std::string> out;
  std::set<std::string> seen;
  auto add = [&](StringRef n) {
    if (!n.empty() && !isCReserved(n) && seen.insert(n.str()).second)
      out.push_back(n.str());
  };
  size_t start = mainStart(text);
  if (start == StringRef::npos)
    return out;
  StringRef body = text.drop_front(start);
  size_t eol = body.find('\n');
  StringRef sig = body.take_front(eol);
  // Parameters: between the signature's parentheses, split at top-level
  // commas.
  size_t lp = sig.find('('), rp = sig.rfind(')');
  if (lp != StringRef::npos && rp != StringRef::npos && rp > lp) {
    StringRef ps = sig.slice(lp + 1, rp);
    int depth = 0;
    size_t from = 0;
    for (size_t i = 0; i <= ps.size(); ++i) {
      if (i < ps.size()) {
        depth += ps[i] == '(' || ps[i] == '[' ? 1 : ps[i] == ')' || ps[i] == ']' ? -1 : 0;
        if (depth || ps[i] != ',')
          continue;
      }
      StringRef p = ps.slice(from, i).trim();
      if (p != "void" && p.contains(' '))
        add(declName(p));
      from = i + 1;
    }
  }
  // Declarations at the top of the body: "T a, b;", "uint8_t local_18[8];".
  if (eol != StringRef::npos) {
    SmallVector<StringRef> lines;
    body.drop_front(eol + 1).split(lines, '\n');
    for (StringRef l : lines) {
      StringRef t = l.trim();
      if (!t.ends_with(";") || t.contains('=') || t.contains('(') || !t.contains(' '))
        break;
      StringRef first = t.take_until([](char c) { return c == ' '; });
      if (first == "return" || first == "goto")
        break;
      // the type is everything up to the first declarator; declarators are
      // the comma-separated pieces (the first one carries the type)
      SmallVector<StringRef> decls;
      t.drop_back().split(decls, ',');
      for (StringRef d : decls)
        add(declName(d));
    }
  }
  // Variables declared where they are first set: "T name = ...;",
  // "T *name = ...;" (two or more words before the name, no punctuation).
  {
    SmallVector<StringRef> lines;
    body.split(lines, '\n');
    for (size_t li = 1; li < lines.size(); ++li) {
      StringRef t = lines[li].trim();
      size_t eq = t.find(" = ");
      if (eq == StringRef::npos)
        continue;
      StringRef lhs = t.take_front(eq);
      if (lhs.find_first_of("()[]=,.-+&|^!<>?:;\"'") != StringRef::npos)
        continue;
      StringRef name = declName(lhs);
      StringRef type = lhs.drop_back(name.size()).rtrim();
      if (name.empty() || type.empty() || type.starts_with("return") || type.starts_with("case"))
        continue;
      add(name);
    }
  }
  // Stack slots wherever they appear.
  for (size_t i = 0; i < body.size();) {
    if (!identStart(body[i]) || (i && identChar(body[i - 1]))) {
      ++i;
      continue;
    }
    size_t j = i;
    while (j < body.size() && identChar(body[j]))
      ++j;
    StringRef id = body.slice(i, j);
    for (StringRef pre : {"local_", "arg_"})
      if (id.starts_with(pre) && id.size() > pre.size() &&
          all_of(id.drop_front(pre.size()), [](char c) { return isHexDigit(c); }))
        add(id);
    i = j;
  }
  return out;
}

std::map<std::string, std::string>
kraftwerk::service::stableVarKeys(StringRef raw, ArrayRef<uint64_t> lineAddrs) {
  std::map<std::string, std::string> keys;
  size_t start = mainStart(raw);
  if (start == StringRef::npos)
    return keys;
  SmallVector<StringRef> lines;
  raw.split(lines, '\n');
  size_t first = size_t(std::count(raw.begin(), raw.begin() + start, '\n'));
  // Parameters are stable: the signature's names.
  std::set<std::string> params;
  {
    StringRef sig = lines[first];
    std::vector<std::string> sv = pseudoVariables(raw.substr(start, sig.size() + 1));
    params.insert(sv.begin(), sv.end());
  }
  auto stable = [&](StringRef n) {
    if (params.count(n.str()))
      return true;
    for (StringRef pre : {"local_", "arg_"})
      if (n.starts_with(pre))
        return true;
    return false;
  };
  // Where an identifier is set: `name = ` (or `op= `) with only a type (or
  // nothing) before it on the line.
  auto setsAt = [](StringRef t, StringRef n) -> std::optional<size_t> {
    size_t from = 0;
    while (true) {
      size_t p = t.find(n, from);
      if (p == StringRef::npos)
        return std::nullopt;
      from = p + 1;
      if (p && identChar(t[p - 1]))
        continue;
      size_t e = p + n.size();
      if (e < t.size() && identChar(t[e]))
        continue;
      StringRef rest = t.drop_front(e);
      static const char *ops[] = {" = ", " += ", " -= ", " |= ", " &= ", " ^= ", " *= ", " <<= ", " >>= "};
      bool assign = false;
      for (const char *op : ops)
        assign |= rest.starts_with(op);
      if (!assign)
        continue;
      if (t.take_front(p).find_first_of("()[]=,.-+&|^!<>?:;\"'") != StringRef::npos)
        continue;
      return p;
    }
  };
  struct Seen {
    uint64_t addr;
    size_t line, col;
    std::string name;
  };
  std::vector<Seen> seen;
  // Variables set only by copies (a loop variable: `i = 0;`, `i = t3;`):
  // the variables they copy, in line order; keyed after the first of those
  // with a key of its own (the copies' lines move with the options).
  std::map<std::string, std::vector<std::string>> copiesOf;
  for (const std::string &v : pseudoVariables(raw)) {
    if (stable(v))
      continue;
    // The first line that sets it from an expression (a copy `v = w;`
    // sits where control flow merges, which other options move), else the
    // first copy, else the first line using it.
    std::optional<Seen> at, copy, any;
    for (size_t li = first + 1; li < lines.size() && li < lineAddrs.size() && !at; ++li) {
      if (!lineAddrs[li])
        continue;
      StringRef t = lines[li].trim();
      if (auto c = setsAt(t, v)) {
        StringRef rhs = t.drop_front(*c + v.size()).ltrim();
        rhs = rhs.drop_until([](char ch) { return ch == ' '; }).trim().rtrim(';').trim();
        if (rhs.starts_with("(") && rhs.contains(')') && !rhs.ends_with(")"))
          rhs = rhs.drop_front(rhs.find(')') + 1).trim(); // a cast
        bool isCopy = !rhs.empty() && all_of(rhs, [](char ch) { return identChar(ch); });
        if (!isCopy)
          at = Seen{lineAddrs[li], li, *c, v};
        else {
          if (!copy)
            copy = Seen{lineAddrs[li], li, *c, v};
          if (!isDigit(rhs[0]))
            copiesOf[v].push_back(rhs.str());
        }
      } else if (!any)
        for (size_t p = t.find(v); p != StringRef::npos; p = t.find(v, p + 1))
          if ((!p || !identChar(t[p - 1])) && (p + v.size() >= t.size() || !identChar(t[p + v.size()]))) {
            any = Seen{lineAddrs[li], li, p, v};
            break;
          }
    }
    if (at || copy || any)
      seen.push_back(at ? *at : copy ? *copy : *any);
    if (at)
      copiesOf.erase(v);
  }
  llvm::sort(seen, [](const Seen &a, const Seen &b) {
    return std::tie(a.addr, a.line, a.col) < std::tie(b.addr, b.line, b.col);
  });
  for (size_t i = 0; i < seen.size(); ++i) {
    unsigned k = 0;
    for (size_t j = i; j > 0 && seen[j - 1].addr == seen[i].addr; --j)
      ++k;
    keys[seen[i].name] = "@" + utohexstr(seen[i].addr, true) + "." + std::to_string(k);
  }
  // Copy-only variables: "<source's key>~N" (N: the how-many-th copy-only
  // variable of that source, in line order).
  std::map<std::string, unsigned> nth;
  for (const Seen &x : seen) {
    auto it = copiesOf.find(x.name);
    if (it == copiesOf.end())
      continue;
    for (const std::string &src : it->second) {
      std::string base;
      if (stable(src))
        base = "@" + src;
      else if (keys.count(src) && !copiesOf.count(src))
        base = keys[src];
      if (base.empty())
        continue;
      keys[x.name] = base + "~" + std::to_string(nth[base]++);
      break;
    }
  }
  return keys;
}

std::map<std::string, std::string>
kraftwerk::service::resolveVarNames(const std::map<std::string, std::string> &stored,
                                    const std::map<std::string, std::string> &keys) {
  std::map<std::string, std::string> out;
  std::map<std::string, std::string> byKey;
  for (const auto &[printer, key] : keys)
    byKey[key] = printer;
  for (const auto &[k, name] : stored) {
    if (StringRef(k).starts_with("@")) {
      if (auto it = byKey.find(k); it != byKey.end())
        out[it->second] = name;
    } else if (!keys.count(k)) {
      out[k] = name; // a parameter, a stack slot (or a key from before)
    }
  }
  return out;
}

std::string kraftwerk::service::storedVarKey(const std::string &printerName,
                                             const std::map<std::string, std::string> &keys) {
  auto it = keys.find(printerName);
  return it == keys.end() ? printerName : it->second;
}

std::string kraftwerk::service::varKeysLine(const std::map<std::string, std::string> &keys) {
  if (keys.empty())
    return "";
  std::string s = "; var keys:";
  for (const auto &[p, k] : keys)
    s += " " + p + "=" + k;
  return s + "\n";
}

std::map<std::string, std::string> kraftwerk::service::parseVarKeys(std::string &text) {
  std::map<std::string, std::string> keys;
  size_t at = text.rfind("; var keys:");
  if (at == std::string::npos || (at && text[at - 1] != '\n'))
    return keys;
  size_t eol = text.find('\n', at);
  StringRef line = StringRef(text).slice(at + 11, eol == std::string::npos ? text.size() : eol);
  SmallVector<StringRef> parts;
  line.split(parts, ' ', -1, false);
  for (StringRef p : parts) {
    auto [n, k] = p.split('=');
    if (!n.empty() && k.starts_with("@"))
      keys[n.str()] = k.str();
  }
  text.erase(at, eol == std::string::npos ? std::string::npos : eol - at + 1);
  return keys;
}

std::map<std::string, std::string>
kraftwerk::service::planVarRenames(StringRef raw, const std::map<std::string, std::string> &current,
                                   const std::vector<std::pair<std::string, std::string>> &request,
                                   std::string &done, std::string &errors) {
  std::vector<std::string> vars = pseudoVariables(raw);
  // Every identifier of the main function: a new name must not clash.
  std::set<std::string> idents;
  size_t start = mainStart(raw);
  StringRef body = start == StringRef::npos ? raw : raw.drop_front(start);
  for (size_t i = 0; i < body.size();) {
    if (identStart(body[i]) && (i == 0 || !identChar(body[i - 1]))) {
      size_t j = i;
      while (j < body.size() && identChar(body[j]))
        ++j;
      idents.insert(body.slice(i, j).str());
      i = j;
    } else {
      ++i;
    }
  }
  std::map<std::string, std::string> next = current;
  for (const auto &[from, toIn] : request) {
    std::string to = StringRef(toIn).trim().str();
    std::string key;
    for (const auto &[pk, pn] : next)
      if (pn == from)
        key = pk;
    if (key.empty() && is_contained(vars, from))
      key = from;
    if (key.empty()) {
      errors += from + ": not a variable of this function (variables: ";
      for (size_t i = 0; i < vars.size() && i < 40; ++i) {
        auto it = next.find(vars[i]);
        errors += (i ? ", " : "") + (it == next.end() ? vars[i] : it->second);
      }
      errors += ")\n";
      continue;
    }
    if (to.empty() || to == key) {
      next.erase(key);
      done += from + " -> " + key + " (the printer's name)\n";
      continue;
    }
    if (!isCIdentifier(to) || isCReserved(to)) {
      errors += from + ": '" + to + "' is not a C identifier or is reserved\n";
      continue;
    }
    // After the rename no other identifier may show as `to`.
    bool clash = false;
    for (const std::string &id : idents) {
      auto it = next.find(id);
      clash |= id != key && (it == next.end() ? id : it->second) == to;
    }
    if (clash) {
      errors += from + ": '" + to + "' is already used in this function\n";
      continue;
    }
    next[key] = to;
    done += from + " -> " + to + "\n";
  }
  return next;
}

std::string kraftwerk::service::applyVarNames(StringRef text, const std::map<std::string, std::string> &names) {
  if (names.empty())
    return text.str();
  size_t start = mainStart(text);
  if (start == StringRef::npos)
    return text.str();
  std::string out = text.take_front(start).str();
  out.reserve(text.size() + 64);
  StringRef s = text.drop_front(start);
  size_t i = 0;
  while (i < s.size()) {
    char c = s[i];
    // comments
    if (c == '/' && i + 1 < s.size() && (s[i + 1] == '/' || s[i + 1] == '*')) {
      size_t e = s[i + 1] == '/' ? s.find('\n', i) : s.find("*/", i + 2);
      e = e == StringRef::npos ? s.size() : (s[i + 1] == '/' ? e : e + 2);
      out += s.slice(i, e);
      i = e;
      continue;
    }
    // string and character literals
    if (c == '"' || c == '\'') {
      size_t j = i + 1;
      while (j < s.size() && s[j] != c && s[j] != '\n')
        j += s[j] == '\\' ? 2 : 1;
      j = std::min(j + 1, s.size());
      out += s.slice(i, j);
      i = j;
      continue;
    }
    // numbers (0x1fu is one token)
    if (std::isdigit((unsigned char)c)) {
      size_t j = i;
      while (j < s.size() && identChar(s[j]))
        ++j;
      out += s.slice(i, j);
      i = j;
      continue;
    }
    if (identStart(c)) {
      size_t j = i;
      while (j < s.size() && identChar(s[j]))
        ++j;
      StringRef id = s.slice(i, j);
      // a field after . or -> is not a variable
      size_t k = out.size();
      while (k > 0 && out[k - 1] == ' ')
        --k;
      bool field = k > 0 && (out[k - 1] == '.' || (k > 1 && out[k - 1] == '>' && out[k - 2] == '-'));
      auto it = field ? names.end() : names.find(id.str());
      out += it == names.end() ? id.str() : it->second;
      i = j;
      continue;
    }
    out += c;
    ++i;
  }
  return out;
}

std::string kraftwerk::service::applyVarNamesIR(StringRef text, const std::map<std::string, std::string> &names) {
  if (names.empty())
    return text.str();
  auto irChar = [](char c) {
    return std::isalnum((unsigned char)c) || c == '_' || c == '.' || c == '$' || c == '-';
  };
  std::string out;
  out.reserve(text.size() + 64);
  size_t i = 0;
  while (i < text.size()) {
    char c = text[i];
    // comments and string constants pass unchanged
    if (c == ';' || c == '"') {
      size_t e = c == ';' ? text.find('\n', i) : text.find('"', i + 1);
      e = e == StringRef::npos ? text.size() : (c == ';' ? e : e + 1);
      out += text.slice(i, e);
      i = e;
      continue;
    }
    if (c == '%' && (i == 0 || !irChar(text[i - 1]))) {
      size_t j = i + 1;
      while (j < text.size() && irChar(text[j]))
        ++j;
      auto it = names.find(text.slice(i + 1, j).str());
      out += '%';
      out += it != names.end() ? it->second : text.slice(i + 1, j).str();
      i = j;
      continue;
    }
    out += c;
    ++i;
  }
  return out;
}
