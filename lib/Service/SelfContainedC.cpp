//===- SelfContainedC.cpp - Pseudo C with the library definitions inlined -===//
//
// makeSelfContained (PseudoC.h): the pseudo C's library #includes replaced
// by the declarations it needs from the platform type library, so the text
// stands alone (and compiles where the printer's C does).
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/PseudoC.h"
#include "kraftwerk/Service/TypeLibrary.h"

#include "llvm/ADT/StringExtras.h"
#include "llvm/Support/JSON.h"

#include <algorithm>
#include <functional>
#include <map>
#include <regex>
#include <set>

using namespace kraftwerk::service;
namespace json = llvm::json;

namespace {

/// Calls `f(identifier)` for the identifiers of C code `s` outside comments,
/// string and character literals and preprocessor lines.
void identifiers(llvm::StringRef s, const std::function<void(llvm::StringRef)> &f) {
  size_t i = 0, n = s.size();
  bool lineStart = true;
  while (i < n) {
    char c = s[i];
    if (c == '\n') {
      lineStart = true;
      ++i;
      continue;
    }
    if (lineStart && (c == ' ' || c == '\t')) {
      ++i;
      continue;
    }
    if (lineStart && c == '#') {  // a preprocessor line
      while (i < n && s[i] != '\n')
        ++i;
      continue;
    }
    lineStart = false;
    if (c == '/' && i + 1 < n && s[i + 1] == '/') {
      while (i < n && s[i] != '\n')
        ++i;
      continue;
    }
    if (c == '/' && i + 1 < n && s[i + 1] == '*') {
      size_t e = s.find("*/", i + 2);
      i = e == llvm::StringRef::npos ? n : e + 2;
      continue;
    }
    if (c == '"' || c == '\'') {
      for (++i; i < n && s[i] != c && s[i] != '\n'; ++i)
        if (s[i] == '\\')
          ++i;
      ++i;
      continue;
    }
    if (llvm::isAlpha(c) || c == '_') {
      size_t b = i;
      while (i < n && (llvm::isAlnum(s[i]) || s[i] == '_'))
        ++i;
      f(s.slice(b, i));
      continue;
    }
    if (llvm::isDigit(c)) {  // a number (its suffix is no identifier)
      while (i < n && (llvm::isAlnum(s[i]) || s[i] == '_' || s[i] == '.'))
        ++i;
      continue;
    }
    ++i;
  }
}

/// `s` without // comments.
std::string stripComments(llvm::StringRef s) {
  std::string out;
  while (!s.empty()) {
    auto [line, rest] = s.split('\n');
    size_t c = line.find("//");
    out += line.substr(0, c).rtrim().str();
    out += '\n';
    s = rest;
  }
  return out;
}

// Names the standard headers kept in the output provide.
const std::set<std::string> &standardNames() {
  static const std::set<std::string> names = {
      "bool", "true", "false", "NULL", "size_t", "ptrdiff_t", "wchar_t", "uintptr_t", "intptr_t",
      "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t"};
  return names;
}

bool isStandardHeader(llvm::StringRef h) {
  return h == "stdbool.h" || h == "stdint.h" || h == "stddef.h";
}

} // namespace

void kraftwerk::service::makeSelfContained(std::string &text, std::vector<uint64_t> &lineAddrs,
                                           const TypeLibrary &lib, bool nonPlatformOnly) {
  bool userOnly = nonPlatformOnly;
  // The lines; the library's #includes go.
  std::vector<std::string> lines;
  for (llvm::StringRef rest = text; !rest.empty();) {
    auto [line, tail] = rest.split('\n');
    lines.push_back(line.str());
    rest = tail;
  }
  lineAddrs.resize(lines.size(), 0);
  std::vector<std::string> kept;
  std::vector<uint64_t> keptAddrs;
  size_t insertAt = std::string::npos;
  for (size_t k = 0; k < lines.size(); ++k) {
    llvm::StringRef l = llvm::StringRef(lines[k]).trim();
    if (userOnly && l.starts_with("#include")) {
      insertAt = kept.size() + 1; // after the #includes
    } else if (l.consume_front("#include <") && l.consume_back(">")) {
      if (!isStandardHeader(l)) {
        if (insertAt == std::string::npos)
          insertAt = kept.size();
        continue;
      }
      insertAt = kept.size() + 1;  // after the standard ones
    }
    kept.push_back(lines[k]);
    keptAddrs.push_back(lineAddrs[k]);
  }
  if (insertAt == std::string::npos || insertAt > kept.size())
    insertAt = 0;

  // What the code uses from the library.
  // User only: the overlay's own entries (the platform's come from the
  // #includes).
  // (and debug info's: neither has headers to include).
  auto wanted = [&](TypeLibrary::Kind k, llvm::StringRef id) {
    return !userOnly || lib.origin(k, id) == "user" || lib.origin(k, id) == "debug";
  };
  auto isType = [&](llvm::StringRef id) {
    const json::Value *d = lib.definition(id);
    const json::Object *o = d ? d->getAsObject() : nullptr;
    return o && !o->get("builtin") && wanted(TypeLibrary::Type, id);
  };
  std::vector<std::string> funcs, consts, roots;
  std::set<std::string> seenIds;
  std::string code;
  for (const std::string &l : kept)
    code += l + "\n";
  identifiers(code, [&](llvm::StringRef id) {
    std::string s = id.str();
    if (standardNames().count(s) || !seenIds.insert(s).second)
      return;
    if (lib.entry(TypeLibrary::Func, id)) {
      if (wanted(TypeLibrary::Func, id))
        funcs.push_back(s);
    } else if (lib.entry(TypeLibrary::Const, id)) {
      if (wanted(TypeLibrary::Const, id))
        consts.push_back(s);
    }
    else if (isType(id))
      roots.push_back(s);
  });
  // Tagged types the code names ("struct stat").
  {
    static const std::regex tag(R"((struct|union|enum)\s+([A-Za-z_]\w*))");
    std::string c = stripComments(code);
    for (auto it = std::sregex_iterator(c.begin(), c.end(), tag); it != std::sregex_iterator(); ++it) {
      std::string t = (*it)[1].str() + " " + (*it)[2].str();
      if (isType(t) && seenIds.insert(t).second)
        roots.push_back(t);
    }
  }

  // Type definitions, dependencies first; a tag used only through a pointer
  // is declared forward, except from a type the code names itself (it may
  // read fields through it: LPFILETIME -> struct _FILETIME).
  std::vector<std::string> defs;
  std::set<std::string> done, forward, defined;
  // What the text defines already (the project's user types).
  std::set<std::string> present;
  {
    std::string c = stripComments(code);
    static const std::regex tagDef(R"((struct|union|enum)\s+([A-Za-z_]\w*)\s*\{)");
    for (auto it = std::sregex_iterator(c.begin(), c.end(), tagDef); it != std::sregex_iterator(); ++it)
      defined.insert((*it)[1].str() + " " + (*it)[2].str());
    static const std::regex typedefName(R"((^|\n)typedef\b[^;]*?\b([A-Za-z_]\w*)\s*(\[[^\]]*\]\s*)*;)");
    for (auto it = std::sregex_iterator(c.begin(), c.end(), typedefName); it != std::sregex_iterator(); ++it)
      done.insert((*it)[2].str());
    static const std::regex define(R"((^|\n)#define\s+([A-Za-z_]\w*))");
    for (auto it = std::sregex_iterator(c.begin(), c.end(), define); it != std::sregex_iterator(); ++it)
      present.insert((*it)[2].str());
  }
  std::set<std::string> direct(roots.begin(), roots.end());
  std::function<void(const std::string &)> emit = [&](const std::string &name) {
    if (!done.insert(name).second || defined.count(name))
      return;
    std::string t = lib.definitionText(name);
    // Without the "// <header>" line.
    std::string body;
    for (llvm::StringRef rest = t; !rest.empty();) {
      auto [line, tail] = rest.split('\n');
      if (!line.starts_with("// <"))
        body += line.str() + "\n";
      rest = tail;
    }
    // "typedef enum _X X;" before "enum _X {...}": C knows no forward
    // enum, so the typedef goes after the definition.
    {
      static const std::regex enumTypedef(R"(^typedef\s+enum\s+([A-Za-z_]\w*)\s+[A-Za-z_]\w*\s*;\n)");
      std::smatch m;
      if (std::regex_search(body, m, enumTypedef) &&
          std::regex_search(body, std::regex("\\benum\\s+" + m[1].str() + "\\s*\\{"))) {
        std::string first = m[0].str();
        body = body.substr(first.size());
        while (!body.empty() && body.back() == '\n')
          body.pop_back();
        body += "\n" + first;
      }
    }
    std::string c = stripComments(body);
    // The tags this text defines ("struct _X {").
    static const std::regex tag(R"((struct|union|enum)\s+([A-Za-z_]\w*)\s*(\{|\*)?)");
    std::vector<std::pair<std::string, char>> tags;
    for (auto it = std::sregex_iterator(c.begin(), c.end(), tag); it != std::sregex_iterator(); ++it) {
      std::string tn = (*it)[1].str() + " " + (*it)[2].str();
      char next = (*it)[3].matched ? (*it)[3].str()[0] : 0;
      tags.push_back({tn, next});
      if (next == '{')
        defined.insert(tn);
    }
    for (auto &[tn, next] : tags) {
      if (defined.count(tn) || !isType(tn))
        continue;
      if (next == '*' && tn.rfind("enum ", 0) != 0 && !direct.count(name))
        forward.insert(tn);
      else
        emit(tn);
    }
    // A plain typedef of a type the code names passes that on
    // (PIMAGE_NT_HEADERS -> PIMAGE_NT_HEADERS64 -> struct _IMAGE_NT_HEADERS64).
    bool chain = direct.count(name) && llvm::StringRef(c).trim().starts_with("typedef") &&
                 c.find('{') == std::string::npos;
    identifiers(c, [&](llvm::StringRef id) {
      std::string s = id.str();
      if (s != name && !standardNames().count(s) && isType(id)) {
        if (chain)
          direct.insert(s);
        emit(s);
      }
    });
    defs.push_back(llvm::StringRef(body).trim().str());
  };
  // The functions' parameter and return types too.
  std::vector<std::string> decls;
  for (const std::string &f : funcs) {
    std::string d = lib.declarationText(f);
    if (d.empty())
      continue;
    if (!llvm::StringRef(d).rtrim().ends_with(";"))
      d += ";";
    decls.push_back(d);
    identifiers(stripComments(d), [&](llvm::StringRef id) {
      std::string s = id.str();
      if (s != f && !standardNames().count(s) && isType(id))
        roots.push_back(s);
    });
    static const std::regex tag(R"((struct|union|enum)\s+([A-Za-z_]\w*)\s*(\*)?)");
    for (auto it = std::sregex_iterator(d.begin(), d.end(), tag); it != std::sregex_iterator(); ++it) {
      std::string tn = (*it)[1].str() + " " + (*it)[2].str();
      if (!isType(tn))
        continue;
      if ((*it)[3].matched && tn.rfind("enum ", 0) != 0)
        forward.insert(tn);
      else
        roots.push_back(tn);
    }
  }
  // KUSER_SHARED_DATA as the pseudo C names it (SharedUserData->Field):
  // the WDK's pointer at its fixed address.
  bool sharedUserData = !userOnly && seenIds.count("SharedUserData") && !present.count("SharedUserData") &&
                        isType("KUSER_SHARED_DATA");
  if (sharedUserData)
    roots.push_back("KUSER_SHARED_DATA");
  // NtCurrentTeb()->Field: the full x64 TEB (winternl's _TEB names few
  // fields), and the PEB where the code reads through it.
  bool teb = !userOnly && code.find("NtCurrentTeb()->") != std::string::npos && isType("TEB64");
  if (teb) {
    llvm::erase(funcs, "NtCurrentTeb");
    llvm::erase_if(decls, [](const std::string &d) { return d.find("NtCurrentTeb(") != std::string::npos; });
    roots.push_back("TEB64");
    if (code.find("ProcessEnvironmentBlock->") != std::string::npos && isType("PEB"))
      roots.push_back("PEB");
  }
  for (const std::string &r : roots)
    emit(r);

  // Constants from the constant sets of the functions (parameters, result)
  // and records used ("FILE_SHARE_NONE" of FILE_SHARE_MODE).
  std::map<std::string, int64_t> setValues;
  auto addSet = [&](llvm::StringRef set) {
    const json::Object *e = lib.entry(TypeLibrary::Consts, set);
    const json::Array *vs = e ? e->getArray("values") : nullptr;
    for (size_t k = 0; vs && k < vs->size(); ++k)
      if (const json::Array *p = (*vs)[k].getAsArray(); p && p->size() == 2)
        if (auto n = (*p)[0].getAsString())
          if (auto v = (*p)[1].getAsInteger())
            setValues.emplace(n->str(), *v);
  };
  for (const std::string &f : funcs)
    if (const json::Object *e = lib.entry(TypeLibrary::Func, f)) {
      if (auto r = e->getString("ret_consts"))
        addSet(*r);
      if (const json::Array *ps = e->getArray("params"))
        for (const json::Value &pv : *ps)
          if (const json::Object *p = pv.getAsObject())
            if (auto c = p->getString("consts"))
              addSet(*c);
    }
  for (const std::string &t : done) {
    const json::Value *r = lib.resolve(json::Value(t));
    const json::Object *o = r ? r->getAsObject() : nullptr;
    const json::Object *b = !o ? nullptr : o->getObject("struct") ? o->getObject("struct") : o->getObject("union");
    if (const json::Object *cs = b ? b->getObject("consts") : nullptr)
      for (const auto &kv : *cs)
        if (auto set = kv.second.getAsString())
          addSet(*set);
  }
  std::vector<std::pair<std::string, int64_t>> constValues;
  for (const std::string &c : consts)
    if (const json::Object *e = present.count(c) ? nullptr : lib.entry(TypeLibrary::Const, c))
      if (auto v = e->getInteger("value"))
        constValues.push_back({c, *v});
  identifiers(code, [&](llvm::StringRef id) {
    auto it = setValues.find(id.str());
    if (it != setValues.end() && !lib.entry(TypeLibrary::Const, id) && !userOnly &&
        std::find_if(constValues.begin(), constValues.end(),
                     [&](auto &cv) { return cv.first == it->first; }) == constValues.end())
      constValues.push_back(*it);
  });

  // The new lines: one-line definitions together, a blank line around
  // the longer ones.
  std::vector<std::string> out;
  if (userOnly) {
    if (defs.empty() && constValues.empty() && decls.empty() && forward.empty())
      return;
    bool hasUser = false, hasDebug = false;
    for (const TypeLibrary *l = &lib; l->baseLibrary(); l = l->baseLibrary())
      (llvm::StringRef(l->name()).rsplit('+').second.starts_with("debug.") ? hasDebug : hasUser) = true;
    out.push_back(hasUser && hasDebug ? "// the project's types and types from debug info"
                  : hasDebug          ? "// types from debug info"
                                      : "// the project's types");
  } else {
    // NULL, wchar_t and size_t come from stddef.h (windows.h had it).
    bool hasStddef = false;
    for (const std::string &l : kept)
      hasStddef |= llvm::StringRef(l).trim() == "#include <stddef.h>";
    if (!hasStddef)
      out.push_back("#include <stddef.h>");
    std::string libName = lib.platformBase().name();
    out.push_back("// self-contained: what this code uses from the " + libName + " type library");
  }
  for (const std::string &f : forward)
    if (!defined.count(f))
      out.push_back(f + ";");
  bool lastLong = false;
  for (const std::string &d : defs) {
    bool isLong = llvm::StringRef(d).contains('\n');
    if ((isLong || lastLong) && !out.back().empty())
      out.push_back("");
    for (llvm::StringRef rest = d; !rest.empty();) {
      auto [line, tail] = rest.split('\n');
      out.push_back(line.str());
      rest = tail;
    }
    lastLong = isLong;
  }
  if (!constValues.empty() && !out.back().empty())
    out.push_back("");
  for (auto &[c, v] : constValues) {
    std::string vs = v < 0 ? "(" + std::to_string(v) + ")"
                     : v > 9 ? "0x" + llvm::utohexstr(uint64_t(v), true)
                             : std::to_string(v);
    // windows.h's handle constant is a HANDLE ((HANDLE)(LONG_PTR)-1).
    if (c == "INVALID_HANDLE_VALUE" && done.count("HANDLE"))
      vs = "((HANDLE)(intptr_t)" + std::to_string(v) + ")";
    out.push_back("#define " + c + " " + vs);
  }
  if (sharedUserData) {
    if (constValues.empty() && !out.back().empty())
      out.push_back("");
    out.push_back("#define SharedUserData ((KUSER_SHARED_DATA *const)0x7FFE0000)");
  }
  if (teb) {
    if (!sharedUserData && constValues.empty() && !out.back().empty())
      out.push_back("");
    out.push_back("TEB64 *NtCurrentTeb(void); // gs:[0x30]");
  }
  if (!decls.empty() && !out.back().empty())
    out.push_back("");
  for (const std::string &d : decls)
    out.push_back(d);
  // One blank line before the code.
  if (insertAt < kept.size() && !llvm::StringRef(kept[insertAt]).trim().empty())
    out.push_back("");

  kept.insert(kept.begin() + insertAt, out.begin(), out.end());
  keptAddrs.insert(keptAddrs.begin() + insertAt, out.size(), 0);
  text.clear();
  for (const std::string &l : kept)
    text += l + "\n";
  lineAddrs = std::move(keptAddrs);
}
