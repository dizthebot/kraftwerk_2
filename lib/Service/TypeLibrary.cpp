//===- TypeLibrary.cpp - Platform type libraries (format v2) --------------===//

#include "kraftwerk/Service/TypeLibrary.h"
#include "kraftwerk/Service/CDecl.h"
#include "kraftwerk/Support/BinaryImage.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/raw_ostream.h"

#include <zlib.h>

#include <algorithm>
#include <set>
#include "llvm/ADT/StringSwitch.h"
#include "llvm/ADT/bit.h"

using namespace kraftwerk::service;
namespace json = llvm::json;

extern "C" {
struct kraftwerk_type_library {
  const char *name;
  const unsigned char *begin, *end;
};
extern const struct kraftwerk_type_library kraftwerk_type_libraries[];
}

namespace {

bool gunzip(const unsigned char *data, size_t size, std::string &out,
            std::string &error) {
  z_stream zs{};
  if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) {
    error = "inflateInit2 failed";
    return false;
  }
  zs.next_in = const_cast<unsigned char *>(data);
  zs.avail_in = unsigned(size);
  char buf[1 << 16];
  int rc;
  do {
    zs.next_out = reinterpret_cast<unsigned char *>(buf);
    zs.avail_out = sizeof(buf);
    rc = inflate(&zs, Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END) {
      error = zs.msg ? zs.msg : "inflate failed";
      inflateEnd(&zs);
      return false;
    }
    out.append(buf, sizeof(buf) - zs.avail_out);
  } while (rc != Z_STREAM_END);
  inflateEnd(&zs);
  return true;
}

int kindOf(llvm::StringRef k) {
  return llvm::StringSwitch<int>(k)
      .Case("type", TypeLibrary::Type)
      .Case("func", TypeLibrary::Func)
      .Case("consts", TypeLibrary::Consts)
      .Case("const", TypeLibrary::Const)
      .Case("umbrella", TypeLibrary::Umbrella)
      .Case("applied", TypeLibrary::Applied)
      .Default(-1);
}

/// "base inner" ("char *p", "int"), without a space when there is no inner.
std::string join(llvm::StringRef base, llvm::StringRef inner) {
  if (inner.empty())
    return base.str();
  return (base + " " + inner).str();
}

std::string hex(uint64_t v) { return llvm::utohexstr(v, /*LowerCase=*/true); }

} // namespace

namespace {
std::mutex routesMu;
std::map<const kraftwerk::BinaryImage *, std::string> routes;
} // namespace

void kraftwerk::service::setTypeLibraryFor(const BinaryImage *image, const std::string &name) {
  std::lock_guard<std::mutex> g(routesMu);
  if (name.empty())
    routes.erase(image);
  else
    routes[image] = name;
}

std::string kraftwerk::service::typeLibraryName(const BinaryImage &img) {
  {
    std::lock_guard<std::mutex> g(routesMu);
    if (auto it = routes.find(&img); it != routes.end())
      return it->second;
  }
  return platformLibraryName(img);
}

std::string kraftwerk::service::platformLibraryName(const BinaryImage &img) {
  const char *plat = img.isPE() ? "windows" : img.isMachO() ? "macos" : "linux";
  const char *arch = img.arch() == BinaryImage::Arch::AArch64 ? "arm64"
                     : img.arch() == BinaryImage::Arch::X86_32 ? "x86"
                     : img.arch() == BinaryImage::Arch::ARM    ? "arm"
                     : img.arch() == BinaryImage::Arch::BPF    ? "bpf"
                                                               : "x64";
  return std::string(plat) + "-" + arch;
}

//===----------------------------------------------------------------------===//
// Loading
//===----------------------------------------------------------------------===//

namespace {
std::mutex libsMu;
std::map<std::string, std::unique_ptr<TypeLibrary>, std::less<>> libs;
} // namespace

const TypeLibrary *TypeLibrary::add(std::unique_ptr<TypeLibrary> lib) {
  std::lock_guard<std::mutex> g(libsMu);
  const TypeLibrary *out = lib && lib->ok() ? lib.get() : nullptr;
  std::string name = lib ? lib->name() : "";
  libs[name] = std::move(lib);
  return out;
}

std::unique_ptr<TypeLibrary> TypeLibrary::overlay(std::string entries, const TypeLibrary &base,
                                                  std::string name) {
  json::Object h{{"format", 2}, {"platform", base.platform()}, {"arch", base.arch()},
                 {"pointer", int64_t(base.pointerSize())}};
  json::Array src;
  for (const std::string &x : base.sources())
    src.push_back(x);
  src.push_back("user");
  h["sources"] = std::move(src);
  std::string head;
  llvm::raw_string_ostream os(head);
  os << json::Value(std::move(h));
  os.flush();
  // {"kind":"header",...} (the loader wants "kind" first).
  head = "{\"kind\":\"header\"," + head.substr(1) + "\n";
  std::unique_ptr<TypeLibrary> lib(new TypeLibrary());
  lib->libName = std::move(name);
  lib->base = &base;
  lib->load(head + entries);
  return lib;
}

const TypeLibrary *TypeLibrary::get(llvm::StringRef name) {
  std::lock_guard<std::mutex> g(libsMu);
  if (auto it = libs.find(name); it != libs.end())
    return it->second && it->second->ok() ? it->second.get() : nullptr;
  std::unique_ptr<TypeLibrary> lib;
  for (const kraftwerk_type_library *e = kraftwerk_type_libraries; e->name; ++e) {
    if (name != e->name)
      continue;
    lib.reset(new TypeLibrary());
    lib->libName = e->name;
    std::string text;
    if (!gunzip(e->begin, size_t(e->end - e->begin), text, lib->loadError))
      break;
    lib->load(text);
    // Windows: types user-mode code meets that the SDK headers lack
    // (KUSER_SHARED_DATA), declared in C and added as platform entries.
    if (lib->ok() && name.starts_with("windows-")) {
      static const char *const kWindowsBuiltin =
#include "WindowsBuiltinTypes.inc"
          ;
      CDeclResult r = parseCDeclarations(kWindowsBuiltin, *lib);
      for (const CDeclError &e : r.errors)
        llvm::errs() << "built-in Windows types, line " << e.line << ": " << e.message << "\n";
      if (!r.entries.empty()) {
        std::unique_ptr<TypeLibrary> full(new TypeLibrary());
        full->libName = e->name;
        full->load(text + (text.empty() || text.back() == '\n' ? "" : "\n") + r.entries);
        if (full->ok())
          lib = std::move(full);
      }
    }
    break;
  }
  const TypeLibrary *out = lib && lib->ok() ? lib.get() : nullptr;
  libs.emplace(name.str(), std::move(lib));
  return out;
}

std::vector<std::string> TypeLibrary::available() {
  std::vector<std::string> out;
  for (const kraftwerk_type_library *e = kraftwerk_type_libraries; e->name; ++e)
    out.push_back(e->name);
  return out;
}

std::unique_ptr<TypeLibrary> TypeLibrary::fromText(std::string text,
                                                   std::string name) {
  std::unique_ptr<TypeLibrary> lib(new TypeLibrary());
  lib->libName = std::move(name);
  lib->load(std::move(text));
  return lib;
}

void TypeLibrary::load(std::string text) {
  data = std::move(text);
  llvm::StringRef rest(data);
  bool first = true;
  while (!rest.empty()) {
    auto [line, next] = rest.split('\n');
    rest = next;
    if (line.empty())
      continue;
    // {"kind":"K","name":"N",...}
    llvm::StringRef s = line;
    if (!s.consume_front("{\"kind\":\"")) {
      loadError = "malformed line: " + line.take_front(60).str();
      return;
    }
    llvm::StringRef kind = s.take_until([](char c) { return c == '"'; });
    s = s.drop_front(kind.size() + 1);
    if (first) {
      first = false;
      auto v = json::parse(line);
      if (!v) {
        loadError = llvm::toString(v.takeError());
        return;
      }
      const json::Object *h = v->getAsObject();
      if (kind != "header" || !h || h->getInteger("format").value_or(0) != 2) {
        loadError = "not a format 2 type library";
        return;
      }
      platformName = h->getString("platform").value_or("").str();
      archName = h->getString("arch").value_or("").str();
      pointer = unsigned(h->getInteger("pointer").value_or(8));
      if (const json::Array *src = h->getArray("sources"))
        for (const json::Value &x : *src)
          if (auto str = x.getAsString())
            sourceNames.push_back(str->str());
      continue;
    }
    int k = kindOf(kind);
    if (k < 0 || !s.consume_front(",\"name\":\""))
      continue;
    llvm::StringRef name = s.take_until([](char c) { return c == '"' || c == '\\'; });
    if (name.size() < s.size() && s[name.size()] == '\\')
      continue; // escaped names do not occur in generated libraries
    index[k].emplace(name, line);
  }
  if (platformName.empty() && loadError.empty())
    loadError = "no header line";
}

llvm::StringRef TypeLibrary::origin(Kind k, llvm::StringRef name) const {
  for (const TypeLibrary *l = this; l; l = l->base) {
    if (!l->own(k, name))
      continue;
    if (!l->base)
      return "platform";
    // Overlays are named PLATFORM+debug.N(+user.M): the last part says.
    llvm::StringRef last = llvm::StringRef(l->libName).rsplit('+').second;
    return last.starts_with("debug.") ? "debug" : "user";
  }
  return "";
}

const json::Object *TypeLibrary::entry(Kind k, llvm::StringRef name) const {
  auto it = index[k].find(name);
  if (it == index[k].end())
    return base ? base->entry(k, name) : nullptr;
  std::lock_guard<std::mutex> g(mu);
  auto &slot = parsed[it->second.data()];
  if (!slot) {
    auto v = json::parse(it->second);
    if (!v) {
      llvm::consumeError(v.takeError());
      slot = std::make_unique<json::Value>(nullptr);
    } else {
      slot = std::make_unique<json::Value>(std::move(*v));
    }
  }
  return slot->getAsObject();
}

std::vector<std::string> TypeLibrary::names(Kind k, llvm::StringRef filter,
                                            unsigned limit,
                                            bool substring) const {
  if (base) {
    // Own entries merged with the base's, sorted.
    std::vector<std::string> out = base->names(k, filter, limit, substring);
    std::set<std::string> all(out.begin(), out.end());
    for (const auto &[name, line] : index[k])
      if (substring ? llvm::StringRef(name).lower().find(filter.lower()) != std::string::npos
                    : name.starts_with(filter))
        all.insert(name.str());
    out.assign(all.begin(), all.end());
    if (out.size() > limit)
      out.resize(limit);
    return out;
  }
  std::vector<std::string> out;
  if (!substring) {
    for (auto it = index[k].lower_bound(filter);
         it != index[k].end() && out.size() < limit && it->first.starts_with(filter);
         ++it)
      out.push_back(it->first.str());
    return out;
  }
  std::string lower = filter.lower();
  for (const auto &[name, line] : index[k]) {
    if (out.size() >= limit)
      break;
    if (name.lower().find(lower) != std::string::npos)
      out.push_back(name.str());
  }
  return out;
}

//===----------------------------------------------------------------------===//
// Type expressions
//===----------------------------------------------------------------------===//

const json::Value *TypeLibrary::definition(llvm::StringRef name) const {
  const json::Object *e = entry(Type, name);
  return e ? e->get("def") : nullptr;
}

const json::Value *TypeLibrary::resolve(const json::Value &t) const {
  const json::Value *cur = &t;
  for (int depth = 0; depth < 64 && cur; ++depth) {
    if (auto name = cur->getAsString()) {
      cur = definition(*name);
      continue;
    }
    const json::Object *o = cur->getAsObject();
    if (!o)
      return nullptr;
    if (const json::Value *td = o->get("typedef")) {
      cur = td;
      continue;
    }
    if (const json::Value *c = o->get("const")) {
      cur = c;
      continue;
    }
    return cur;
  }
  return nullptr;
}

TypeLibrary::Layout TypeLibrary::layout(const json::Value &t) const {
  Layout l;
  const json::Value *r = resolve(t);
  const json::Object *o = r ? r->getAsObject() : nullptr;
  if (!o)
    return l;
  if (const json::Object *b = o->getObject("builtin")) {
    llvm::StringRef cls = b->getString("class").value_or("int");
    l.cls = cls == "fp" ? Layout::FP : cls == "void" ? Layout::Void : Layout::Int;
    l.size = l.align = uint64_t(b->getInteger("size").value_or(0));
    l.isSigned = b->getBoolean("signed").value_or(false);
    // long double is 16-byte aligned on x86-64 Linux, 8 on Windows: the
    // size is what callers use; alignment only matters for records.
    return l;
  }
  if (o->get("ptr")) {
    l.cls = Layout::Pointer;
    l.size = l.align = pointer;
    return l;
  }
  if (const json::Value *a = o->get("array")) {
    Layout e = layout(*a);
    l.cls = Layout::Array;
    l.size = e.size * uint64_t(o->getInteger("n").value_or(0));
    l.align = e.align;
    return l;
  }
  if (o->get("fn")) {
    l.cls = Layout::Function;
    return l;
  }
  for (const char *kw : {"struct", "union"})
    if (const json::Object *rec = o->getObject(kw)) {
      l.cls = Layout::Record;
      l.size = uint64_t(rec->getInteger("size").value_or(0));
      l.align = uint64_t(rec->getInteger("align").value_or(0));
      return l;
    }
  if (const json::Object *e = o->getObject("enum")) {
    l.cls = Layout::Int;
    l.size = l.align = uint64_t(e->getInteger("size").value_or(4));
    l.isSigned = true;
    return l;
  }
  if (o->get("opaque"))
    l.cls = Layout::Record;
  return l;
}

namespace {

/// C declarator spelling (see TypeLibrary::spell).
struct Speller {
  const TypeLibrary &lib;
  /// Spell typedef names as what they stand for (inline records keep the
  /// typedef's name: they have no other).
  bool canonical = false;

  std::string pointer(const json::Value &pointee, const std::string &inner) const {
    const json::Object *o = pointee.getAsObject();
    if (o && (o->get("array") || o->get("fn")))
      return spell(pointee, "(*" + inner + ")");
    return spell(pointee, "*" + inner);
  }

  std::string spell(const json::Value &t, const std::string &inner) const {
    if (auto s = t.getAsString()) {
      if (canonical)
        if (const json::Value *d = lib.definition(*s))
          if (const json::Object *dobj = d->getAsObject())
            if (const json::Value *td = dobj->get("typedef")) {
              const json::Object *to = td->getAsObject();
              if (!to || !(to->get("struct") || to->get("union") || to->get("enum")))
                return spell(*td, inner);
            }
      return join(*s, inner);
    }
    const json::Object *o = t.getAsObject();
    if (!o)
      return join("?", inner);
    if (const json::Value *c = o->get("const")) {
      const json::Object *co = c->getAsObject();
      if (co && co->get("ptr"))
        return pointer(*co->get("ptr"), inner.empty() ? "const" : "const " + inner);
      return "const " + spell(*c, inner);
    }
    if (const json::Value *p = o->get("ptr"))
      return pointer(*p, inner);
    if (const json::Value *a = o->get("array")) {
      auto n = o->getInteger("n");
      return spell(*a, inner + "[" + (n ? std::to_string(*n) : "") + "]");
    }
    if (const json::Object *f = o->getObject("fn")) {
      std::string params;
      const json::Array *ps = f->getArray("params");
      if (ps)
        for (const json::Value &p : *ps)
          params += (params.empty() ? "" : ", ") + spell(p, "");
      if (f->getBoolean("variadic").value_or(false))
        params += params.empty() ? "..." : ", ...";
      else if (params.empty())
        params = "void";
      const json::Value *ret = f->get("ret");
      return ret ? spell(*ret, inner + "(" + params + ")") : join("void", inner);
    }
    for (const char *kw : {"struct", "union", "enum"})
      if (o->get(kw))
        return join(std::string(kw) + " { ... }", inner);
    if (auto k = o->getString("opaque"))
      return join(k->str(), inner);
    return join("?", inner);
  }
};

void recordBody(const TypeLibrary &lib, const json::Object &rec, unsigned indent,
                uint64_t baseBits, std::string &out) {
  Speller sp{lib};
  std::string pad(indent * 2, ' ');
  const json::Object *consts = rec.getObject("consts");
  if (const json::Array *fs = rec.getArray("fields"))
    for (const json::Value &fv : *fs) {
      const json::Array *f = fv.getAsArray();
      if (!f || f->size() < 3)
        continue;
      llvm::StringRef name = (*f)[0].getAsString().value_or("");
      const json::Value &ft = (*f)[1];
      int64_t off = (*f)[2].getAsInteger().value_or(-1);
      const json::Object *fo = ft.getAsObject();
      const char *kw = fo ? (fo->get("struct") ? "struct" : fo->get("union") ? "union" : nullptr)
                          : nullptr;
      if (kw) { // an inline record member
        out += pad + kw + " {\n";
        recordBody(lib, *fo->getObject(kw), indent + 1, off >= 0 ? baseBits + off : baseBits, out);
        out += pad + "}" + (name.empty() ? "" : " " + name.str()) + ";";
      } else {
        out += pad + sp.spell(ft, name.str());
        if (f->size() > 3)
          out += " : " + std::to_string((*f)[3].getAsInteger().value_or(0));
        out += ";";
      }
      if (off >= 0) {
        uint64_t bits = baseBits + uint64_t(off);
        out += " // +0x" + hex(bits / 8);
        if (bits % 8)
          out += " bit " + std::to_string(bits % 8);
      }
      if (consts)
        if (auto set = consts->getString(name))
          out += (off >= 0 ? ", " : " // ") + set->str();
      out += "\n";
    }
}

} // namespace

std::string TypeLibrary::spell(const json::Value &t, llvm::StringRef decl) const {
  return Speller{*this}.spell(t, decl.str());
}

std::string TypeLibrary::canonicalSpelling(const json::Value &t) const {
  return Speller{*this, /*canonical=*/true}.spell(t, "");
}

std::string TypeLibrary::definitionText(llvm::StringRef name) const {
  const json::Object *e = entry(Type, name);
  const json::Object *d = e ? e->getObject("def") : nullptr;
  if (!d)
    return "";
  std::string out;
  if (auto h = e->getString("header"))
    out += "// <" + h->str() + ">\n";
  auto record = [&](const json::Object &o, llvm::StringRef head, llvm::StringRef tail) {
    for (const char *kw : {"struct", "union"})
      if (const json::Object *rec = o.getObject(kw)) {
        out += head.str() + (head.empty() ? "" : " ") + "{ // " +
               std::to_string(rec->getInteger("size").value_or(0)) + " bytes\n";
        recordBody(*this, *rec, 1, 0, out);
        out += "}" + tail.str() + ";\n";
        return true;
      }
    if (const json::Object *en = o.getObject("enum")) {
      out += head.str() + (head.empty() ? "" : " ") + "{\n";
      if (const json::Array *vs = en->getArray("values"))
        for (const json::Value &vv : *vs)
          if (const json::Array *v = vv.getAsArray(); v && v->size() == 2)
            out += "  " + (*v)[0].getAsString().value_or("").str() + " = " +
                   std::to_string((*v)[1].getAsInteger().value_or(0)) + ",\n";
      out += "}" + tail.str() + ";\n";
      return true;
    }
    return false;
  };
  if (const json::Value *td = d->get("typedef")) {
    const json::Object *to = td->getAsObject();
    if (to && (to->get("struct") || to->get("union") || to->get("enum"))) {
      const char *kw = to->get("struct") ? "struct" : to->get("union") ? "union" : "enum";
      record(*to, std::string("typedef ") + kw, " " + name.str());
    } else {
      out += "typedef " + spell(*td, name) + ";\n";
      // typedef struct _X X: show the record too.
      if (auto target = td->getAsString())
        if (const json::Object *te = entry(Type, *target))
          if (const json::Object *tdef = te->getObject("def");
              tdef && (tdef->get("struct") || tdef->get("union") || tdef->get("enum"))) {
            out += "\n";
            record(*tdef, *target, "");
          }
    }
    return out;
  }
  if (record(*d, name, ""))
    return out;
  if (const json::Object *b = d->getObject("builtin"))
    return out + "// " + name.str() + ": built-in type, " +
           std::to_string(b->getInteger("size").value_or(0)) + " bytes\n";
  if (d->get("opaque"))
    return out + name.str() + "; // declared, not defined\n";
  return out;
}

std::string TypeLibrary::declarationText(llvm::StringRef func) const {
  const json::Object *f = entry(Func, func);
  if (!f)
    return "";
  std::string params;
  if (const json::Array *ps = f->getArray("params"))
    for (const json::Value &pv : *ps) {
      const json::Object *p = pv.getAsObject();
      if (!p)
        continue;
      const json::Value *t = p->get("type");
      params += (params.empty() ? "" : ", ") +
                (t ? spell(*t, p->getString("name").value_or("")) : std::string("?"));
    }
  if (f->getBoolean("variadic").value_or(false))
    params += params.empty() ? "..." : ", ...";
  else if (params.empty())
    params = "void";
  std::string decl = func.str() + "(" + params + ")";
  const json::Value *ret = f->get("ret");
  std::string s = ret ? spell(*ret, decl) : "void " + decl;
  if (auto cc = f->getString("cc"))
    s = "/* " + cc->str() + " */ " + s;
  return s;
}

std::string TypeLibrary::includeFor(llvm::StringRef header) const {
  for (const auto &[name, line] : index[Umbrella]) {
    const json::Object *u = entry(Umbrella, name);
    if (const json::Array *c = u ? u->getArray("covers") : nullptr)
      for (const json::Value &h : *c)
        if (h.getAsString() == header)
          return name.str();
  }
  return base ? base->includeFor(header) : header.str();
}

std::string TypeLibrary::constantName(llvm::StringRef set, int64_t value) const {
  const json::Object *c = entry(Consts, set);
  const json::Array *vs = c ? c->getArray("values") : nullptr;
  if (!vs)
    return "";
  std::vector<std::pair<std::string, uint64_t>> values;
  for (const json::Value &vv : *vs)
    if (const json::Array *v = vv.getAsArray(); v && v->size() == 2)
      values.push_back({(*v)[0].getAsString().value_or("").str(),
                        uint64_t((*v)[1].getAsInteger().value_or(0))});
  // An exact match first (also combined constants such as GENERIC_ALL).
  // The type's width: a negative value of a 32-bit set matches its bits.
  uint64_t mask = ~uint64_t(0);
  if (auto t = c->get("type")) {
    uint64_t size = layout(*t).size;
    if (size && size < 8)
      mask = (uint64_t(1) << (size * 8)) - 1;
  }
  uint64_t v = uint64_t(value) & mask;
  for (auto &[n, x] : values)
    if ((x & mask) == v)
      return n;
  if (!c->getBoolean("flags").value_or(false) || v == 0)
    return "";
  // Flags: the largest members first, each only if all its bits are left.
  std::stable_sort(values.begin(), values.end(), [](const auto &a, const auto &b) {
    return llvm::popcount(a.second) > llvm::popcount(b.second);
  });
  uint64_t left = v;
  std::vector<std::string> parts;
  for (auto &[n, x] : values) {
    uint64_t bits = x & mask;
    if (bits && (left & bits) == bits) {
      parts.push_back(n);
      left &= ~bits;
    }
  }
  if (parts.empty())
    return "";
  std::string s = llvm::join(parts, " | ");
  if (left)
    s += " | 0x" + hex(left);
  return s;
}
