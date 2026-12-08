//===- PyCode.cpp - Marshaled Python code objects -------------------------===//

#include "kraftwerk/ML/PyCode.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/ADT/StringSet.h"
#include "llvm/Support/FormatVariadic.h"

#include <cmath>
#include <cstring>
#include <functional>
#include <set>

using namespace llvm;

namespace kraftwerk::ml::py {

namespace {

//===----------------------------------------------------------------------===//
// marshal
//===----------------------------------------------------------------------===//

class Unmarshaller {
public:
  explicit Unmarshaller(ArrayRef<uint8_t> d) : d(d) {}
  ObjRef object(unsigned depth = 0);
  std::string err;
  size_t pos = 0;

private:
  ArrayRef<uint8_t> d;
  std::vector<ObjRef> refs;
  /// False while the object is still being read: a reference to it then
  /// gets a placeholder, so the decoded graph never has a cycle.
  std::vector<bool> done;

  bool fail(std::string m) {
    if (err.empty())
      err = formatv("{0} at offset {1}", m, pos).str();
    return false;
  }
  bool need(size_t n) { return pos + n <= d.size() || fail("data ends"); }
  bool u8(uint8_t &v) {
    if (!need(1))
      return false;
    v = d[pos++];
    return true;
  }
  bool i32(int64_t &v) {
    if (!need(4))
      return false;
    uint32_t x = uint32_t(d[pos]) | uint32_t(d[pos + 1]) << 8 |
                 uint32_t(d[pos + 2]) << 16 | uint32_t(d[pos + 3]) << 24;
    pos += 4;
    v = int32_t(x);
    return true;
  }
  bool bytes(size_t n, std::string &s) {
    if (!need(n))
      return false;
    s.assign(reinterpret_cast<const char *>(d.data() + pos), n);
    pos += n;
    return true;
  }
  bool code(ObjRef &o, unsigned depth);
  bool codeLayout(int layout, Code &c, unsigned depth);
  bool strObj(unsigned depth, std::string &s);
  bool tupleOfStrings(unsigned depth, std::vector<std::string> &out);
};

bool Unmarshaller::strObj(unsigned depth, std::string &s) {
  ObjRef o = object(depth + 1);
  if (!o)
    return false;
  if (o->kind != Obj::Str && o->kind != Obj::Bytes)
    return fail("expected a string");
  s = o->s;
  return true;
}

bool Unmarshaller::tupleOfStrings(unsigned depth, std::vector<std::string> &out) {
  ObjRef o = object(depth + 1);
  if (!o)
    return false;
  if (o->kind != Obj::Tuple)
    return fail("expected a tuple of names");
  for (const ObjRef &x : o->items) {
    if (x->kind != Obj::Str)
      return fail("expected a name");
    out.push_back(x->s);
  }
  return true;
}

bool Unmarshaller::codeLayout(int layout, Code &c, unsigned depth) {
  c.layout = layout;
  int64_t nlocals = 0;
  if (!i32(c.argcount))
    return false;
  if (layout >= 38 && !i32(c.posonly))
    return false;
  if (!i32(c.kwonly))
    return false;
  if (layout < 311 && !i32(nlocals))
    return false;
  if (!i32(c.stacksize) || !i32(c.flags))
    return false;
  ObjRef bc = object(depth + 1);
  if (!bc || bc->kind != Obj::Bytes)
    return fail("code: bytecode is not bytes");
  c.bytecode = bc->s;
  ObjRef consts = object(depth + 1);
  if (!consts || consts->kind != Obj::Tuple)
    return fail("code: constants are not a tuple");
  c.consts = consts->items;
  if (!tupleOfStrings(depth, c.names))
    return false;
  if (layout >= 311) {
    if (!tupleOfStrings(depth, c.locals))
      return false;
    ObjRef kinds = object(depth + 1);
    if (!kinds || kinds->kind != Obj::Bytes)
      return fail("code: localspluskinds are not bytes");
    if (!strObj(depth, c.filename) || !strObj(depth, c.name) ||
        !strObj(depth, c.qualname) || !i32(c.firstLine))
      return false;
    ObjRef lt = object(depth + 1), et = lt ? object(depth + 1) : nullptr;
    if (!lt || !et || lt->kind != Obj::Bytes || et->kind != Obj::Bytes)
      return fail("code: line or exception table is not bytes");
  } else {
    std::vector<std::string> free, cell;
    if (!tupleOfStrings(depth, c.locals) || !tupleOfStrings(depth, free) ||
        !tupleOfStrings(depth, cell))
      return false;
    c.locals.insert(c.locals.end(), cell.begin(), cell.end());
    c.locals.insert(c.locals.end(), free.begin(), free.end());
    if (!strObj(depth, c.filename) || !strObj(depth, c.name) ||
        !i32(c.firstLine))
      return false;
    c.qualname = c.name;
    ObjRef lt = object(depth + 1);
    if (!lt || lt->kind != Obj::Bytes)
      return fail("code: line table is not bytes");
  }
  return true;
}

bool Unmarshaller::code(ObjRef &o, unsigned depth) {
  // The layout is not recorded: try each, newest first, from the same
  // position and reference table.
  size_t start = pos, nrefs = refs.size();
  for (int layout : {311, 38, 30}) {
    pos = start;
    refs.resize(nrefs);
    done.resize(nrefs);
    err.clear();
    auto c = std::make_shared<Code>();
    if (codeLayout(layout, *c, depth)) {
      o->kind = Obj::CodeObj;
      o->code = std::move(c);
      return true;
    }
  }
  return fail("code object in no known layout");
}

ObjRef Unmarshaller::object(unsigned depth) {
  if (depth > 200) {
    fail("nested too deep");
    return nullptr;
  }
  uint8_t t;
  if (!u8(t))
    return nullptr;
  bool flag = t & 0x80;
  t &= 0x7f;
  if (t == 'r') {
    int64_t idx;
    if (!i32(idx))
      return nullptr;
    if (idx < 0 || size_t(idx) >= refs.size() || !refs[idx]) {
      fail("bad reference");
      return nullptr;
    }
    if (!done[idx]) {
      auto cyc = std::make_shared<Obj>();
      cyc->kind = Obj::Unknown;
      cyc->s = "<reference to an enclosing object>";
      return cyc;
    }
    return refs[idx];
  }
  auto o = std::make_shared<Obj>();
  size_t slot = refs.size();
  if (flag) {
    refs.push_back(o); // reserved before children, as CPython does
    done.push_back(false);
  }
  int64_t n;
  bool ok = true;
  switch (t) {
  case '0': o->kind = Obj::Null; break;
  case 'N': o->kind = Obj::None; break;
  case 'F': o->kind = Obj::False; break;
  case 'T': o->kind = Obj::True; break;
  case 'S': o->kind = Obj::StopIteration; break;
  case '.': o->kind = Obj::Ellipsis; break;
  case 'i':
    o->kind = Obj::Int;
    ok = i32(o->i);
    break;
  case 'l': {
    // Digits of 15 bits, least significant first; the sign is n's.
    ok = i32(n);
    if (!ok)
      break;
    uint64_t count = n < 0 ? uint64_t(-n) : uint64_t(n);
    if (count > 100000) {
      ok = fail("huge integer");
      break;
    }
    unsigned __int128 v = 0;
    bool fits = count <= 8;
    std::string hex;
    std::vector<uint16_t> digits;
    for (uint64_t k = 0; k < count && ok; ++k) {
      if (!need(2)) {
        ok = false;
        break;
      }
      uint16_t dg = uint16_t(d[pos] | d[pos + 1] << 8);
      pos += 2;
      digits.push_back(dg);
    }
    if (!ok)
      break;
    if (fits) {
      for (size_t k = digits.size(); k-- > 0;)
        v = v << 15 | digits[k];
      fits = v <= uint64_t(INT64_MAX);
    }
    if (fits) {
      o->kind = Obj::Int;
      o->i = n < 0 ? -int64_t(v) : int64_t(v);
    } else {
      o->kind = Obj::BigInt;
      o->s = formatv("{0}<{1}-digit integer>", n < 0 ? "-" : "", count).str();
    }
    break;
  }
  case 'g':
    o->kind = Obj::Float;
    if ((ok = need(8))) {
      memcpy(&o->f, d.data() + pos, 8);
      pos += 8;
    }
    break;
  case 'y':
    o->kind = Obj::Complex;
    if ((ok = need(16))) {
      memcpy(&o->f, d.data() + pos, 8);
      memcpy(&o->f2, d.data() + pos + 8, 8);
      pos += 16;
    }
    break;
  case 'f': case 'x': {
    o->kind = t == 'f' ? Obj::Float : Obj::Complex;
    for (int part = 0; part < (t == 'f' ? 1 : 2) && ok; ++part) {
      uint8_t len;
      std::string s;
      ok = u8(len) && bytes(len, s);
      (part ? o->f2 : o->f) = ok ? strtod(s.c_str(), nullptr) : 0;
    }
    break;
  }
  case 's':
    o->kind = Obj::Bytes;
    ok = i32(n) && (n >= 0 || fail("negative length")) && bytes(size_t(n), o->s);
    break;
  case 't': case 'u': case 'a': case 'A':
    o->kind = Obj::Str;
    ok = i32(n) && (n >= 0 || fail("negative length")) && bytes(size_t(n), o->s);
    break;
  case 'z': case 'Z': {
    o->kind = Obj::Str;
    uint8_t len;
    ok = u8(len) && bytes(len, o->s);
    break;
  }
  case '(': case ')': case '[': case '<': case '>': {
    o->kind = t == '[' ? Obj::List : t == '<' ? Obj::Set
              : t == '>' ? Obj::FrozenSet : Obj::Tuple;
    if (t == ')') {
      uint8_t c;
      ok = u8(c);
      n = c;
    } else {
      ok = i32(n) && (n >= 0 || fail("negative length"));
    }
    if (ok && size_t(n) > d.size() - pos)
      ok = fail("more items than bytes");
    for (int64_t k = 0; ok && k < n; ++k) {
      ObjRef x = object(depth + 1);
      if (!x) {
        ok = false;
        break;
      }
      o->items.push_back(std::move(x));
    }
    break;
  }
  case '{':
    o->kind = Obj::Dict;
    for (;;) {
      ObjRef k = object(depth + 1);
      if (!k) {
        ok = false;
        break;
      }
      if (k->kind == Obj::Null)
        break;
      ObjRef v = object(depth + 1);
      if (!v) {
        ok = false;
        break;
      }
      o->items.push_back(std::move(k));
      o->items.push_back(std::move(v));
    }
    break;
  case ':': // slice (3.14)
    o->kind = Obj::Slice;
    for (int k = 0; k < 3 && ok; ++k) {
      ObjRef x = object(depth + 1);
      ok = x != nullptr;
      if (ok)
        o->items.push_back(std::move(x));
    }
    break;
  case 'c':
    ok = code(o, depth);
    break;
  default:
    ok = fail(formatv("unknown marshal type 0x{0:x-2}", unsigned(t)).str());
  }
  if (!ok)
    return nullptr;
  if (flag) {
    refs[slot] = o;
    done[slot] = true;
  }
  return o;
}

//===----------------------------------------------------------------------===//
// Opcode tables
//===----------------------------------------------------------------------===//

enum ArgKind { OTHER, CONST, NAME, LOCAL, FREE, JREL, COMPARE };
struct OpInfo {
  const char *name = nullptr;
  unsigned caches = 0;
  ArgKind kind = OTHER;
  bool hasArg = false;
};

struct Table {
  OpInfo ops[256];
  unsigned haveArgument = 0, extendedArg = 0;
  std::vector<const char *> cmp, nb;
  int resume = -1;
};

const Table &table314() {
  static Table t = [] {
    Table t;
#define PY_HAVE_ARGUMENT(n) t.haveArgument = n;
#define PY_EXTENDED_ARG(n) t.extendedArg = n;
#define PY_OP(op, nm, c, k, a) t.ops[op] = {nm, c, k, a != 0};
#define PY_CMP(...) t.cmp = {__VA_ARGS__};
#define PY_NB(...) t.nb = {__VA_ARGS__};
#include "PyOpcodes314.inc"
#undef PY_HAVE_ARGUMENT
#undef PY_EXTENDED_ARG
#undef PY_OP
#undef PY_CMP
#undef PY_NB
    for (int k = 0; k < 256; ++k)
      if (t.ops[k].name && !strcmp(t.ops[k].name, "RESUME"))
        t.resume = k;
    return t;
  }();
  return t;
}

/// True if every instruction decodes with the table (named opcode, caches
/// in bounds, operands in range).
bool decodes(const Code &c, const Table &t) {
  const std::string &b = c.bytecode;
  if (b.size() < 2 || b.size() % 2)
    return false;
  // RESUME within the first instructions (generators, closures and cells
  // set up before it).
  bool resume = false;
  for (size_t i = 0; i < b.size() && i < 1024 && !resume;) {
    resume = uint8_t(b[i]) == t.resume;
    const OpInfo &oi = t.ops[uint8_t(b[i])];
    i += 2 + 2 * (oi.name ? oi.caches : 0);
  }
  if (!resume)
    return false;
  unsigned ext = 0;
  for (size_t i = 0; i < b.size();) {
    uint8_t op = b[i];
    unsigned arg = uint8_t(b[i + 1]) | ext << 8;
    const OpInfo &oi = t.ops[op];
    if (!oi.name || !strcmp(oi.name, "CACHE"))
      return false;
    ext = op == t.extendedArg ? arg : 0;
    if (oi.kind == CONST && oi.hasArg && arg >= c.consts.size())
      return false;
    i += 2 + 2 * oi.caches;
    if (i > b.size())
      return false;
  }
  return true;
}

bool usable314(const Code &c) {
  if (c.layout != 311 || !decodes(c, table314()))
    return false;
  for (const ObjRef &k : c.consts)
    if (k->kind == Obj::CodeObj && !usable314(*k->code))
      return false;
  return true;
}

/// Python-like repr of a str (`bytes` false: UTF-8 kept) or bytes (bytes
/// >= 0x80 escaped). Quotes as Python picks them.
std::string quoted(StringRef s, size_t maxLen, bool bytes = false) {
  bool dq = s.contains('\'') && !s.contains('"');
  char q = dq ? '"' : '\'';
  std::string out(1, q);
  size_t n = 0;
  for (size_t k = 0; k < s.size(); ++k) {
    unsigned char ch = s[k];
    if (n >= maxLen && (bytes || (ch & 0xc0) != 0x80)) {
      out += "...";
      break;
    }
    ++n;
    if (ch == uint8_t(q) || ch == '\\')
      out += '\\', out += char(ch);
    else if (ch == '\n')
      out += "\\n";
    else if (ch == '\r')
      out += "\\r";
    else if (ch == '\t')
      out += "\\t";
    else if (ch < 0x20 || ch == 0x7f || (bytes && ch >= 0x80))
      out += formatv("\\x{0:x-2}", unsigned(ch)).str();
    else
      out += char(ch);
  }
  return out + q;
}

} // namespace

bool unmarshal(ArrayRef<uint8_t> data, ObjRef &out, std::string &err) {
  Unmarshaller u(data);
  out = u.object();
  if (!out) {
    err = u.err.empty() ? "malformed marshal data" : u.err;
    return false;
  }
  if (u.pos != data.size())
    err = formatv("{0} bytes after the object", data.size() - u.pos).str();
  return true;
}

std::string repr(const Obj &o, size_t maxLen) {
  auto list = [&](const char *open, const char *close) {
    std::string s = open;
    for (size_t k = 0; k < o.items.size(); ++k) {
      if (s.size() > maxLen) {
        s += ", ...";
        break;
      }
      s += (k ? ", " : "") + repr(*o.items[k], maxLen);
    }
    if (o.kind == Obj::Tuple && o.items.size() == 1)
      s += ",";
    return s + close;
  };
  char buf[64];
  switch (o.kind) {
  case Obj::None: return "None";
  case Obj::True: return "True";
  case Obj::False: return "False";
  case Obj::Ellipsis: return "Ellipsis";
  case Obj::StopIteration: return "StopIteration";
  case Obj::Null: return "<NULL>";
  case Obj::Int: return std::to_string(o.i);
  case Obj::BigInt: return o.s;
  case Obj::Float: {
    // Python's repr: the shortest text that reads back as the same double.
    if (std::isnan(o.f))
      return "nan";
    if (std::isinf(o.f))
      return o.f < 0 ? "-inf" : "inf";
    for (int prec = 1; prec <= 17; ++prec) {
      snprintf(buf, sizeof buf, "%.*g", prec, o.f);
      if (strtod(buf, nullptr) == o.f)
        break;
    }
    std::string t = buf;
    // Python uses exponents from 1e16 and below 1e-4 only.
    if (t.find('e') != std::string::npos) {
      double a = std::fabs(o.f);
      if (a >= 1e-4 && a < 1e16) {
        snprintf(buf, sizeof buf, "%.17f", o.f);
        t = buf;
        while (t.size() > 1 && t.back() == '0')
          t.pop_back();
      } else {
        // 1e+16 -> 1e+16, 1e-05 -> 1e-05: Python writes the same.
        return t;
      }
    }
    if (t.find_first_of(".e") == std::string::npos)
      t += ".0";
    else if (t.back() == '.')
      t += "0";
    return t;
  }
  case Obj::Complex:
    snprintf(buf, sizeof buf, "(%g%+gj)", o.f, o.f2);
    return buf;
  case Obj::Bytes: return "b" + quoted(o.s, maxLen, true);
  case Obj::Str: return quoted(o.s, maxLen);
  case Obj::Tuple: return list("(", ")");
  case Obj::List: return list("[", "]");
  case Obj::Set: return list("{", "}");
  case Obj::FrozenSet: return list("frozenset({", "})");
  case Obj::Slice: return list("slice(", ")");
  case Obj::Dict: {
    std::string s = "{";
    for (size_t k = 0; k + 1 < o.items.size(); k += 2)
      s += (k ? ", " : "") + repr(*o.items[k], maxLen) + ": " +
           repr(*o.items[k + 1], maxLen);
    return s + "}";
  }
  case Obj::CodeObj:
    return "<code object " + o.code->name + ">";
  case Obj::Unknown: return o.s.empty() ? "?" : o.s;
  }
  return "?";
}

std::string guessVersion(const Code &c) {
  if (usable314(c))
    return "3.14";
  switch (c.layout) {
  case 311: return "3.11 or later (not 3.14)";
  case 38: return "3.8-3.10";
  default: return "3.0-3.7";
  }
}

void disassemble(const Code &c, raw_ostream &os) {
  std::function<void(const Code &, unsigned)> one = [&](const Code &c,
                                                        unsigned depth) {
    std::string pad(depth * 2, ' ');
    os << pad << "code " << c.qualname << " (" << c.filename << ":"
       << c.firstLine << "), " << c.argcount << " args, Python "
       << guessVersion(c) << "\n";
    if (!usable314(c)) {
      os << pad << "  names: " << join(c.names, ", ") << "\n";
      os << pad << "  locals: " << join(c.locals, ", ") << "\n";
      std::string cs;
      for (const ObjRef &k : c.consts)
        cs += (cs.empty() ? "" : ", ") + repr(*k);
      os << pad << "  constants: " << cs << "\n";
      os << pad << "  (" << c.bytecode.size()
         << " bytes of bytecode; disassembly needs that Python's opcode "
            "table)\n";
    } else {
      const Table &t = table314();
      const std::string &b = c.bytecode;
      unsigned ext = 0;
      for (size_t i = 0; i < b.size();) {
        uint8_t op = b[i];
        unsigned arg = uint8_t(b[i + 1]) | ext << 8;
        const OpInfo &oi = t.ops[op];
        size_t next = i + 2 + 2 * oi.caches;
        std::string argText;
        bool hasArg = oi.hasArg;
        StringRef name = oi.name;
        auto local = [&](unsigned k) {
          return k < c.locals.size() ? c.locals[k] : "<" + std::to_string(k) + ">";
        };
        auto nameAt = [&](unsigned k) {
          return k < c.names.size() ? c.names[k] : "<" + std::to_string(k) + ">";
        };
        if (hasArg) {
          switch (oi.kind) {
          case CONST:
            argText = arg < c.consts.size() ? repr(*c.consts[arg]) : "?";
            break;
          case NAME:
            if (name == "LOAD_GLOBAL")
              argText = nameAt(arg >> 1) + (arg & 1 ? " + NULL" : "");
            else if (name == "LOAD_ATTR")
              argText = nameAt(arg >> 1) + (arg & 1 ? " + NULL|self" : "");
            else if (name == "LOAD_SUPER_ATTR")
              argText = nameAt(arg >> 2);
            else
              argText = nameAt(arg);
            break;
          case LOCAL: case FREE:
            if (name.count("FAST") >= 2)
              argText = local(arg >> 4) + ", " + local(arg & 15);
            else
              argText = local(arg);
            break;
          case JREL: {
            bool back = name.contains("BACKWARD") || name == "END_ASYNC_FOR";
            uint64_t target = back ? next - 2 * uint64_t(arg)
                                   : next + 2 * uint64_t(arg);
            argText = formatv("to {0}", target).str();
            break;
          }
          case COMPARE:
            argText = (arg >> 5) < t.cmp.size() ? t.cmp[arg >> 5] : "?";
            break;
          case OTHER:
            if (name == "BINARY_OP" && arg < t.nb.size())
              argText = t.nb[arg];
            break;
          }
        }
        os << pad << formatv("  {0,4}  {1,-24}", i, oi.name);
        if (hasArg)
          os << formatv(" {0}", arg);
        if (!argText.empty())
          os << " (" << argText << ")";
        os << "\n";
        ext = op == t.extendedArg ? arg : 0;
        i = next;
      }
    }
    for (const ObjRef &k : c.consts)
      if (k->kind == Obj::CodeObj) {
        os << "\n";
        one(*k->code, depth + 1);
      }
  };
  one(c, 0);
}

CodeReport judge(const Code &c) {
  CodeReport r;
  std::set<std::string> names, strings;
  std::function<void(const Code &)> walk = [&](const Code &x) {
    names.insert(x.names.begin(), x.names.end());
    std::function<void(const Obj &)> consts = [&](const Obj &o) {
      if (o.kind == Obj::Str || o.kind == Obj::Bytes)
        strings.insert(o.s);
      for (const ObjRef &i : o.items)
        consts(*i);
      if (o.kind == Obj::CodeObj)
        walk(*o.code);
    };
    for (const ObjRef &k : x.consts)
      consts(*k);
  };
  walk(c);
  r.names.assign(names.begin(), names.end());
  r.strings.assign(strings.begin(), strings.end());
  // Names that reach the operating system, the interpreter's internals or
  // arbitrary imports.
  static const StringSet<> danger = {
      "__import__", "eval", "exec", "compile", "open", "system", "popen",
      "Popen", "subprocess", "os", "posix", "nt", "spawnv", "spawnl",
      "execv", "execve", "execl", "execlp", "execvp", "fork", "getattr",
      "setattr", "delattr", "globals", "locals", "vars", "__builtins__",
      "builtins", "__globals__", "__subclasses__", "__class__", "__bases__",
      "__mro__", "__code__", "__reduce__", "__reduce_ex__", "importlib",
      "import_module", "socket", "urllib", "urlopen", "requests", "http",
      "ctypes", "cffi", "pickle", "marshal", "shutil", "rmtree", "remove",
      "unlink", "breakpoint", "pty", "webbrowser", "sys", "check_output",
      "check_call", "getoutput", "loads", "dlopen", "cdll"};
  static const StringSet<> dangerStrings = {
      "os", "subprocess", "posix", "nt", "builtins", "socket", "ctypes",
      "pty", "importlib", "sh", "/bin/sh", "/bin/bash", "bash", "cmd.exe",
      "powershell"};
  // getattr and its kin with constant plain names are ordinary; with a
  // dunder name among the constants they walk into the interpreter.
  bool dunder = false;
  for (const std::string &v : r.strings)
    dunder |= StringRef(v).starts_with("__") && StringRef(v).ends_with("__");
  for (const std::string &n : r.names) {
    bool attrFn = n == "getattr" || n == "setattr" || n == "delattr";
    if (danger.count(n) && (!attrFn || dunder))
      r.reasons.push_back("names " + n + (attrFn ? " with a dunder name" : ""));
  }
  for (const std::string &v : r.strings)
    if (StringRef(v).starts_with("__") && StringRef(v).ends_with("__") &&
        v.size() > 4 && v != "__name__" && v != "__init__" && v != "__call__")
      r.reasons.push_back("constant " + quoted(v, 60));
  for (const std::string &s : r.strings) {
    StringRef v = s;
    if (dangerStrings.count(v) || v.starts_with("http://") ||
        v.starts_with("https://") || v.contains("curl ") ||
        v.contains("wget ") || v.contains("/bin/sh"))
      r.reasons.push_back("constant " + quoted(v, 60));
  }
  r.verdict = r.reasons.empty() ? Verdict::Unknown : Verdict::Dangerous;
  return r;
}

} // namespace kraftwerk::ml::py
