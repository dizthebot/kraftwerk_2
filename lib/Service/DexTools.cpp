//===- DexTools.cpp - Agent tools for DEX/APK sessions --------------------===//

#include "kraftwerk/Service/DexTools.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/FormatVariadic.h"

#include <algorithm>

using namespace llvm;
using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

struct DexTool {
  std::string name, description;
  json::Value parameters;
  std::function<std::string(DexToolContext &, const json::Object &)> run;
};

struct Err {
  std::string message;
};

json::Object prop(StringRef type, StringRef desc) { return json::Object{{"type", type}, {"description", desc}}; }

json::Value schema(std::initializer_list<std::pair<const char *, json::Object>> list,
                   std::vector<std::string> required) {
  json::Object props;
  for (auto &[k, v] : list)
    props[k] = json::Object(v);
  json::Array req;
  for (auto &r : required)
    req.push_back(r);
  return json::Object{{"type", "object"}, {"properties", std::move(props)}, {"required", std::move(req)}};
}

std::string argStr(const json::Object &a, StringRef k, StringRef def = "") {
  if (auto s = a.getString(k))
    return s->str();
  return def.str();
}
int64_t argInt(const json::Object &a, StringRef k, int64_t def) {
  if (auto i = a.getInteger(k))
    return *i;
  return def;
}

/// Case-insensitive substring match; an empty pattern matches everything.
bool matches(StringRef text, StringRef pat) { return pat.empty() || text.contains_insensitive(pat); }

/// A method given as "Lcls;->name(..)R", or "Lcls;->name" / "cls.name" when
/// that is unique: the full symbol.
std::string resolveMethod(DexSession &s, StringRef in) {
  StringRef cls, rest;
  if (in.contains("->")) {
    std::tie(cls, rest) = in.split("->");
  } else {
    size_t dot = in.rfind('.');
    if (dot == StringRef::npos)
      throw Err{"give the method as Lpkg/Cls;->name(args)Ret"};
    cls = in.substr(0, dot);
    rest = in.substr(dot + 1);
  }
  std::string c = cls.str();
  if (!StringRef(c).starts_with("L")) {
    std::replace(c.begin(), c.end(), '.', '/');
    c = "L" + c + ";";
  }
  std::vector<std::string> hits;
  for (const auto &ci : s.classes()) {
    if (ci.descriptor != c)
      continue;
    for (const auto &m : ci.methods) {
      std::string sym = ci.descriptor + "->" + m.name + m.proto;
      if (m.name + m.proto == rest || (!rest.contains('(') && m.name == rest))
        hits.push_back(sym);
    }
  }
  if (hits.size() == 1)
    return hits[0];
  if (hits.empty())
    throw Err{"no method " + in.str()};
  std::string msg = "ambiguous, give the full prototype:";
  for (auto &h : hits)
    msg += "\n  " + h;
  throw Err{msg};
}

const std::vector<DexTool> &dexTools() {
  static const std::vector<DexTool> t = [] {
    std::vector<DexTool> t;
    t.push_back({"list_classes", "Classes of the app (descriptor, superclass, method count). Filter by a substring.",
                 schema({{"filter", prop("string", "substring of the class descriptor")},
                         {"limit", prop("integer", "at most this many, default 200")}},
                        {}),
                 [](DexToolContext &c, const json::Object &a) {
                   std::string f = argStr(a, "filter");
                   size_t limit = size_t(std::clamp<int64_t>(argInt(a, "limit", 200), 1, 5000)), n = 0, total = 0;
                   std::string out;
                   for (const auto &ci : c.session.classes()) {
                     if (!matches(ci.descriptor, f) && !matches(c.session.userName(ci.descriptor), f))
                       continue;
                     if (++total > limit)
                       continue;
                     std::string un = c.session.userName(ci.descriptor);
                     out += formatv("{0}{1} extends {2} ({3} methods)\n", ci.descriptor,
                                    un.empty() ? "" : " \"" + un + "\"", ci.super, ci.methods.size());
                     ++n;
                   }
                   if (total > n)
                     out += formatv("; {0} of {1} matching classes shown\n", n, total);
                   return out.empty() ? std::string("; no classes match\n") : out;
                 }});
    t.push_back({"list_methods", "Methods and fields of one class.",
                 schema({{"class", prop("string", "class descriptor, e.g. Lcom/example/Foo;")}}, {"class"}),
                 [](DexToolContext &c, const json::Object &a) {
                   std::string cls = argStr(a, "class");
                   for (const auto &ci : c.session.classes()) {
                     if (ci.descriptor != cls)
                       continue;
                     std::string out = formatv("{0} extends {1}{2}\n", ci.descriptor, ci.super,
                                               ci.source.empty() ? "" : " (source " + ci.source + ")");
                     auto comments = c.session.comments();
                     auto note = [&](const std::string &sym) {
                       std::string r, un = c.session.userName(sym);
                       if (!un.empty())
                         r += " \"" + un + "\"";
                       if (auto it = comments.find(sym); it != comments.end())
                         r += "  // " + it->second;
                       return r;
                     };
                     if (std::string n = note(ci.descriptor); !n.empty())
                       out += "  user:" + n + "\n";
                     for (const auto &f : ci.fields)
                       out += "  field " + f.first + ":" + f.second + note(ci.descriptor + "->" + f.first + ":" + f.second) + "\n";
                     for (const auto &m : ci.methods) {
                       std::string sym = ci.descriptor + "->" + m.name + m.proto;
                       out += "  " + sym + (m.hasCode ? "" : " (no code)") + note(sym) + "\n";
                     }
                     return out;
                   }
                   throw Err{"no class " + cls};
                 }});
    t.push_back({"view_method",
                 "A method's code. view: java (structured pseudo-Java, default), smali, jir (SSA IR), jni (compilable "
                 "JNI C), llvm or llvm-opt (LLVM IR, object operations as runtime calls), dex. deobfuscate: decrypt "
                 "strings, thread flattened control flow, remove opaque predicates, simplify MBA, resolve reflection.",
                 schema({{"method", prop("string", "Lpkg/Cls;->name(args)Ret (or Lpkg/Cls;->name if unique)")},
                         {"view", prop("string", "java | smali | jir | jni | llvm | llvm-opt | dex")},
                         {"deobfuscate", prop("boolean", "default false")}},
                        {"method"}),
                 [](DexToolContext &c, const json::Object &a) {
                   std::string sym = resolveMethod(c.session, argStr(a, "method"));
                   std::string kind = argStr(a, "view", "java");
                   static const char *kinds[] = {"java", "smali", "jir", "jni", "llvm", "llvm-opt", "dex"};
                   if (std::none_of(std::begin(kinds), std::end(kinds), [&](const char *k) { return kind == k; }))
                     throw Err{"unknown view " + kind};
                   bool deobf = a.getBoolean("deobfuscate").value_or(false);
                   DexSession::View v = c.session.view(sym, kind, deobf && kind != "smali" && kind != "dex");
                   if (c.emit)
                     c.emit("open_method", json::Object{{"sym", json::fixUTF8(sym)}});
                   std::string out = "; " + sym + "\n";
                   if (!v.stats.empty())
                     out += "; " + v.stats + "\n";
                   if (!v.error.empty())
                     out += "; error: " + v.error + "\n";
                   // Which literals were encrypted in the DEX.
                   for (const DexSession::View::Mark &m : v.marks)
                     out += "; decrypted (line " + std::to_string(m.line) + ", by " + m.method +
                            "): " + m.literal + "\n";
                   return out + v.text;
                 }});
    t.push_back({"xrefs",
                 "Where a method, field (Lcls;->name:Type) or class is used, and for a method also what it calls.",
                 schema({{"ref", prop("string", "method, field or class descriptor")}}, {"ref"}),
                 [](DexToolContext &c, const json::Object &a) {
                   std::string ref = argStr(a, "ref");
                   if (ref.find("->") != std::string::npos && ref.find('(') == std::string::npos &&
                       ref.find(':') == std::string::npos)
                     ref = resolveMethod(c.session, ref);
                   std::string out;
                   auto refs = c.session.xrefs(ref);
                   out += formatv("; {0} references to {1}\n", refs.size(), ref);
                   for (const auto &r : refs)
                     out += formatv("{0} @{1:x4} {2}\n", r.method, r.pc, r.kind);
                   if (ref.find('(') != std::string::npos) {
                     auto callees = c.session.callees(ref);
                     out += formatv("; {0} calls from it\n", callees.size());
                     for (auto &x : callees)
                       out += x + "\n";
                   }
                   return out;
                 }});
    t.push_back({"strings", "String literals (as written in the DEX, i.e. encrypted ones still encrypted) and where "
                            "they are used. Filter by a substring.",
                 schema({{"filter", prop("string", "substring")}, {"limit", prop("integer", "default 300")}}, {}),
                 [](DexToolContext &c, const json::Object &a) {
                   std::string f = argStr(a, "filter");
                   size_t limit = size_t(std::clamp<int64_t>(argInt(a, "limit", 300), 1, 10000)), n = 0, total = 0;
                   std::string out;
                   for (const auto &r : c.session.strings()) {
                     if (!matches(r.text, f))
                       continue;
                     if (++total > limit)
                       continue;
                     std::string lit;
                     raw_string_ostream os(lit);
                     printEscapedString(r.text, os);
                     out += formatv("\"{0}\"  {1} @{2:x4}\n", os.str(), r.method, r.pc);
                     ++n;
                   }
                   if (total > n)
                     out += formatv("; {0} of {1} matching uses shown\n", n, total);
                   return out.empty() ? std::string("; no strings match\n") : out;
                 }});
    t.push_back({"rename",
                 "Give a class (Lpkg/Cls;), method (Lpkg/Cls;->name(args)Ret) or field (Lpkg/Cls;->name:Type) a "
                 "readable name, saved in the project. The java view prints it instead of the obfuscated name. "
                 "METHOD#VAR renames a local variable or parameter of the method's java view (VAR as shown, e.g. "
                 "Lpkg/Cls;->run#str1). An empty name removes it.",
                 schema({{"sym", prop("string", "class, method or field symbol")},
                         {"name", prop("string", "a Java identifier (simple name, no package)")}},
                        {"sym", "name"}),
                 [](DexToolContext &c, const json::Object &a) {
                   std::string sym = argStr(a, "sym"), name = argStr(a, "name"), error;
                   // METHOD#local: a local variable or parameter of the java view.
                   std::string local;
                   if (size_t h = sym.find('#'); h != std::string::npos) {
                     local = sym.substr(h);
                     sym.resize(h);
                   }
                   if (sym.find('(') == std::string::npos && sym.find("->") != std::string::npos &&
                       sym.find(':') == std::string::npos)
                     sym = resolveMethod(c.session, sym);
                   sym += local;
                   if (!c.session.rename(sym, name, error))
                     throw Err{error};
                   if (c.emit)
                     c.emit("annotate", json::Object{{"sym", json::fixUTF8(sym)}, {"name", json::fixUTF8(name)}});
                   return name.empty() ? "removed the name of " + sym + "\n" : "renamed " + sym + " to " + name + "\n";
                 }});
    t.push_back({"comment", "Attach a comment to a class, method or field, saved in the project (shown above the "
                            "method in the java view). An empty text removes it.",
                 schema({{"sym", prop("string", "class, method or field symbol")}, {"text", prop("string", "comment")}},
                        {"sym", "text"}),
                 [](DexToolContext &c, const json::Object &a) {
                   std::string sym = argStr(a, "sym"), text = argStr(a, "text"), error;
                   if (sym.find('(') == std::string::npos && sym.find("->") != std::string::npos &&
                       sym.find(':') == std::string::npos)
                     sym = resolveMethod(c.session, sym);
                   if (!c.session.setComment(sym, text, error))
                     throw Err{error};
                   if (c.emit)
                     c.emit("annotate", json::Object{{"sym", json::fixUTF8(sym)}, {"comment", json::fixUTF8(text)}});
                   return "commented " + sym + "\n";
                 }});
    t.push_back({"read_result", "Read more of a long tool result that was cut off (results are numbered result#N).",
                 schema({{"id", prop("integer", "N of result#N")},
                         {"offset", prop("integer", "character offset")},
                         {"length", prop("integer", "characters, default 6000")}},
                        {"id"}),
                 [](DexToolContext &c, const json::Object &a) {
                   unsigned id = unsigned(argInt(a, "id", 0));
                   auto it = c.store.results.find(id);
                   if (it == c.store.results.end())
                     throw Err{"no result#" + std::to_string(id)};
                   size_t off = size_t(std::max<int64_t>(argInt(a, "offset", 0), 0));
                   size_t len = size_t(std::clamp<int64_t>(argInt(a, "length", 6000), 100, 20000));
                   const std::string &s = it->second;
                   if (off >= s.size())
                     return "; end of result (" + std::to_string(s.size()) + " characters)\n";
                   std::string part = s.substr(off, len);
                   return part + formatv("\n; characters {0}..{1} of {2}\n", off, off + part.size(), s.size()).str();
                 }});
    return t;
  }();
  return t;
}

} // namespace

json::Array service::dexToolSchemas() {
  json::Array out;
  for (const DexTool &t : dexTools())
    out.push_back(json::Object{{"type", "function"},
                               {"function", json::Object{{"name", t.name},
                                                         {"description", t.description},
                                                         {"parameters", t.parameters}}}});
  return out;
}

std::string service::runDexTool(DexToolContext &ctx, StringRef name, StringRef argumentsJson) {
  const DexTool *tool = nullptr;
  for (const DexTool &t : dexTools())
    if (t.name == name)
      tool = &t;
  if (!tool)
    return "error: unknown tool " + name.str();
  json::Object args;
  if (!argumentsJson.trim().empty()) {
    auto v = json::parse(argumentsJson);
    if (!v) {
      consumeError(v.takeError());
      return "error: arguments are not valid JSON";
    }
    if (auto *o = v->getAsObject())
      args = std::move(*o);
    else
      return "error: arguments must be a JSON object";
  }
  try {
    return json::fixUTF8(tool->run(ctx, args));
  } catch (const Err &e) {
    return "error: " + json::fixUTF8(e.message);
  }
}

std::string service::dexAgentSystemPrompt(DexSession &session) {
  std::string s = R"(You are a reverse-engineering assistant inside Kraftwerk Studio, here working on an Android app (DEX bytecode), possibly obfuscated (renamed identifiers, encrypted strings, flattened control flow, opaque predicates, mixed boolean-arithmetic, reflection).

You work through tools. Prefer facts from tools over guesses and say when something is a hypothesis. Name methods as Lpkg/Cls;->name(args)Ret (they become links in the user's view). Keep answers short and concrete.

How to work:
- Start from the user's current method (given in the context) unless asked otherwise.
- `view_method` with the default java view to read code; `deobfuscate: true` when strings look encrypted or the code is a dispatcher loop, an opaque condition or long arithmetic/bitwise chains. Its first lines say what deobfuscation did (strings decrypted, jumps threaded, ...).
- `smali` or `dex` when you need exact bytecode, `jir` for the SSA form.
- `xrefs` for callers and callees, `strings` to find where literals are used, `list_classes`/`list_methods` to find your way.
- `rename` and `comment` record what you found (classes, methods, fields; `METHOD#VAR` for a local variable or parameter of the java view); do it for code you have understood. Names show in later java views.
- Tool results longer than a few thousand characters are cut; use `read_result` for more.
)";
  s += formatv("\nThe app: {0} ({1}, {2} DEX file(s)), {3} classes, {4} methods.\n", session.path(), session.format(),
               session.dexFiles(), session.classes().size(), session.methodCount())
           .str();
  return json::fixUTF8(s);
}
