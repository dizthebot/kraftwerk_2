//===- Rtti.cpp - C++ run-time type information ---------------------------===//
//
// Kraftwerk™ © 2026 Peter Garba
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/Rtti.h"

#include "llvm/ADT/STLExtras.h"
#include "llvm/Demangle/Demangle.h"

#include <map>
#include <optional>
#include <set>

using namespace kraftwerk;
using namespace kraftwerk::service;

namespace {

struct Reader {
  const BinaryImage &img;
  unsigned pb;
  uint64_t base;

  std::optional<uint64_t> uint(uint64_t a, unsigned n) const {
    llvm::ArrayRef<uint8_t> b = img.bytesAt(a);
    if (b.size() < n)
      return std::nullopt;
    uint64_t v = 0;
    for (unsigned k = 0; k < n; ++k)
      v |= uint64_t(b[k]) << (8 * k);
    return v;
  }
  std::optional<uint64_t> ptr(uint64_t a) const { return uint(a, pb); }
  std::optional<uint32_t> u32(uint64_t a) const {
    auto v = uint(a, 4);
    return v ? std::optional<uint32_t>(uint32_t(*v)) : std::nullopt;
  }
  /// An MSVC RTTI reference: an RVA on x64, an address on x86.
  std::optional<uint64_t> ref(uint64_t a) const {
    auto v = u32(a);
    if (!v || !*v)
      return std::nullopt;
    uint64_t r = pb == 8 ? base + *v : *v;
    if (img.bytesAt(r).empty())
      return std::nullopt;
    return r;
  }
  bool code(uint64_t v) const {
    if (img.arch() == BinaryImage::Arch::ARM)
      v &= ~uint64_t(1);
    return v && img.isExecutable(v);
  }
  /// A NUL-terminated string of printable characters at a (at most 4 KiB).
  std::optional<std::string> cstr(uint64_t a) const {
    llvm::ArrayRef<uint8_t> b = img.bytesAt(a);
    std::string s;
    for (size_t i = 0; i < b.size() && i < 4096; ++i) {
      if (!b[i])
        return s;
      if (b[i] < 0x20 || b[i] >= 0x7f)
        return std::nullopt;
      s += char(b[i]);
    }
    return std::nullopt;
  }
};

/// "class std::vector<int, class std::allocator<int>>" ->
/// "std::vector<int, std::allocator<int>>".
std::string tidy(std::string s) {
  for (const char *kw : {"class ", "struct ", "union ", "enum "}) {
    size_t n = strlen(kw);
    for (size_t p = 0; (p = s.find(kw, p)) != std::string::npos;) {
      if (p == 0 || !(std::isalnum((unsigned char)s[p - 1]) || s[p - 1] == '_'))
        s.erase(p, n);
      else
        p += n;
    }
  }
  return s;
}

/// ".?AVFoo@ns@@" -> "ns::Foo" (empty when it does not demangle).
std::string msvcName(llvm::StringRef decorated) {
  if (!decorated.consume_front(".?A") || decorated.size() < 3)
    return "";
  std::string d = llvm::demangle(("?x@@3" + decorated + "A").str());
  llvm::StringRef r(d);
  if (!r.consume_back(" x") || r.starts_with("?"))
    return "";
  return tidy(r.str());
}

void msvc(const BinaryImage &img, std::vector<RttiClass> &out) {
  Reader rd{img, img.arch() == BinaryImage::Arch::X86_32 ? 4u : 8u, img.imageBase()};
  const unsigned pb = rd.pb;
  std::map<uint64_t, RttiClass> byTd; // type descriptor -> class

  // A type descriptor: { vftable of type_info, spare, ".?A..." }.
  auto typeDesc = [&](uint64_t td) -> RttiClass * {
    if (auto it = byTd.find(td); it != byTd.end())
      return &it->second;
    auto name = rd.cstr(td + 2 * pb);
    if (!name || !llvm::StringRef(*name).starts_with(".?A"))
      return nullptr;
    std::string dm = msvcName(*name);
    if (dm.empty())
      return nullptr;
    RttiClass c;
    c.name = dm;
    c.decorated = *name;
    c.typeInfo = td;
    c.isStruct = llvm::StringRef(*name).starts_with(".?AU");
    return &byTd.emplace(td, std::move(c)).first->second;
  };

  // A class hierarchy descriptor: { signature, attributes, count, base
  // class array }; each base class descriptor: { type descriptor,
  // contained bases, mdisp, pdisp, vdisp, attributes }. The first entry is
  // the class itself.
  auto hierarchy = [&](RttiClass &c, uint64_t chd) {
    if (!c.bases.empty())
      return;
    auto n = rd.u32(chd + 8);
    auto arr = rd.ref(chd + 12);
    if (!n || !arr || *n == 0 || *n > 4096)
      return;
    for (uint32_t i = 1; i < *n; ++i) {
      auto bcd = rd.ref(*arr + 4 * i);
      if (!bcd)
        break;
      auto td = rd.ref(*bcd);
      RttiClass *b = td ? typeDesc(*td) : nullptr;
      if (!b)
        continue;
      RttiBase base;
      base.name = b->name;
      base.mdisp = int32_t(rd.u32(*bcd + 8).value_or(0));
      base.pdisp = int32_t(rd.u32(*bcd + 12).value_or(uint32_t(-1)));
      base.vdisp = int32_t(rd.u32(*bcd + 16).value_or(0));
      c.bases.push_back(std::move(base));
    }
  };

  // Complete object locators: the slot before each vftable points to one.
  // x64: signature 1 and its own RVA at +20; x86: signature 0 and a type
  // descriptor whose name is decorated.
  struct Table { uint64_t addr, col, td, chd; uint32_t offset; };
  std::vector<Table> tables;
  std::set<uint64_t> starts;
  for (const BinaryImage::Segment &sg : img.segments()) {
    if (sg.executable)
      continue;
    uint64_t a0 = (sg.addr + pb - 1) & ~uint64_t(pb - 1);
    for (uint64_t a = a0; a + 2 * pb <= sg.addr + sg.bytes.size(); a += pb) {
      auto col = rd.ptr(a);
      if (!col || *col < rd.base || img.isExecutable(*col))
        continue;
      auto sig = rd.u32(*col);
      if (!sig || *sig != (pb == 8 ? 1u : 0u))
        continue;
      if (pb == 8 && rd.u32(*col + 20) != uint32_t(*col - rd.base))
        continue;
      auto f = rd.ptr(a + pb);
      if (!f || !rd.code(*f))
        continue;
      auto td = rd.ref(*col + 12);
      auto chd = rd.ref(*col + 16);
      if (!td || !chd || !typeDesc(*td))
        continue;
      tables.push_back({a + pb, *col, *td, *chd, rd.u32(*col + 4).value_or(0)});
      starts.insert(a + pb);
    }
  }
  for (const Table &t : tables) {
    RttiClass &c = byTd.at(t.td);
    hierarchy(c, t.chd);
    RttiVtable v;
    v.addr = t.addr;
    v.locator = t.col;
    v.offset = t.offset;
    for (unsigned i = 0; i < 4096; ++i) {
      uint64_t s = t.addr + uint64_t(i) * pb;
      if (i && starts.count(s + pb)) // the next table's locator slot
        break;
      auto f = rd.ptr(s);
      if (!f || !rd.code(*f))
        break;
      v.slots.push_back(*f);
    }
    if (t.offset)
      for (const RttiBase &b : c.bases)
        if (!b.isVirtual() && uint32_t(b.mdisp) == t.offset) {
          v.forBase = b.name;
          break;
        }
    c.vtables.push_back(std::move(v));
  }

  // Type descriptors without a vftable (thrown types, classes without
  // virtual functions): their names in the data sections.
  for (const BinaryImage::Segment &sg : img.segments()) {
    if (sg.executable)
      continue;
    llvm::StringRef bytes(reinterpret_cast<const char *>(sg.bytes.data()), sg.bytes.size());
    for (size_t p = 0; (p = bytes.find(".?A", p)) != llvm::StringRef::npos; p += 3) {
      uint64_t td = sg.addr + p - 2 * pb;
      if (p < 2 * pb || (td & (pb - 1)) || byTd.count(td))
        continue;
      auto vt = rd.ptr(td);
      auto spare = rd.ptr(td + pb);
      if (!vt || !spare || *spare != 0 || (*vt && img.bytesAt(*vt).empty()))
        continue;
      typeDesc(td);
    }
  }

  for (auto &[td, c] : byTd) {
    llvm::sort(c.vtables, [](auto &x, auto &y) { return x.offset < y.offset; });
    out.push_back(std::move(c));
  }
}

/// "typeinfo for ns::Foo" -> "ns::Foo".
std::string itaniumName(llvm::StringRef mangled, llvm::StringRef prefix) {
  std::string d = llvm::demangle(mangled.str());
  llvm::StringRef r(d);
  if (!r.consume_front(prefix))
    return "";
  return r.str();
}

void itanium(const BinaryImage &img, std::vector<RttiClass> &out) {
  Reader rd{img,
            img.pointerBytes(),
            0};
  const unsigned pb = rd.pb;
  std::map<std::string, RttiClass> byName;
  std::map<uint64_t, std::string> tiName; // typeinfo object -> class
  for (auto &[addr, sym] : img.symbolList()) {
    llvm::StringRef s(sym);
    if (s.starts_with("_ZTI")) {
      std::string n = itaniumName(s, "typeinfo for ");
      if (n.empty())
        continue;
      RttiClass &c = byName[n];
      c.name = n;
      c.decorated = s.drop_front(4).str();
      c.typeInfo = addr;
      tiName[addr] = n;
    }
  }
  // The kind of a type info ("...__si_class_type_infoE"), from the vtable its
  // vptr points into: an import, a symbol, or the type info of that table.
  std::map<uint64_t, std::string> kinds;
  auto kindOf = [&](uint64_t ti) -> std::string {
    if (auto imp = img.dataImports().find(ti); imp != img.dataImports().end())
      return imp->second;
    if (auto imp = img.importAt(ti))
      return *imp;
    auto vp = rd.ptr(ti);
    if (!vp || *vp < 2 * pb || *vp % pb || img.isExecutable(*vp))
      return "";
    auto [it, isNew] = kinds.try_emplace(*vp);
    if (!isNew)
      return it->second;
    if (img.bytesAt(*vp - pb).empty() && !img.symbolAt(*vp - 2 * pb))
      return "";
    std::string k = img.symbolAt(*vp - 2 * pb).value_or("");
    if (k.empty())
      if (auto self = rd.ptr(*vp - pb))
        if (auto name = rd.ptr(*self + pb))
          k = rd.cstr(*name).value_or("");
    return it->second = k;
  };
  auto isClassKind = [](llvm::StringRef k) {
    return k.contains("__class_type_info") || k.contains("__si_class_type_info") ||
           k.contains("__vmi_class_type_info");
  };
  // Type infos without a symbol.
  auto addTypeInfo = [&](uint64_t a) {
    if (tiName.count(a) || !isClassKind(kindOf(a)))
      return;
    auto np = rd.ptr(a + pb);
    auto mangled = np ? rd.cstr(*np) : std::nullopt;
    if (!mangled || mangled->empty())
      return;
    llvm::StringRef m(*mangled);
    m.consume_front("*"); // GCC: names to compare by address
    std::string n = itaniumName(("_ZTI" + m).str(), "typeinfo for ");
    if (n.empty())
      return;
    RttiClass &c = byName[n];
    if (!c.typeInfo) {
      c.name = n;
      c.decorated = m.str();
      c.typeInfo = a;
    }
    tiName[a] = n;
  };
  for (const BinaryImage::Segment &sg : img.segments()) {
    if (sg.executable)
      continue;
    for (uint64_t a = (sg.addr + pb - 1) & ~uint64_t(pb - 1);
         a + 2 * pb <= sg.addr + sg.bytes.size(); a += pb)
      addTypeInfo(a);
  }
  // Bases: the type info's vptr points into the vtable of its kind.
  for (auto &[n, c] : byName) {
    std::string kind = kindOf(c.typeInfo);
    if (kind.find("__si_class_type_info") != std::string::npos) {
      if (auto b = rd.ptr(c.typeInfo + 2 * pb); b && tiName.count(*b))
        c.bases.push_back({tiName[*b], 0, -1, 0});
    } else if (kind.find("__vmi_class_type_info") != std::string::npos) {
      auto count = rd.u32(c.typeInfo + 2 * pb + 4);
      for (uint32_t i = 0; count && i < *count && i < 256; ++i) {
        uint64_t e = c.typeInfo + 2 * pb + 8 + uint64_t(i) * 2 * pb;
        auto b = rd.ptr(e);
        auto flags = rd.uint(e + pb, pb);
        if (!b || !flags || !tiName.count(*b))
          continue;
        int64_t off = pb == 8 ? int64_t(*flags) : int64_t(int32_t(*flags));
        RttiBase base{tiName[*b], int32_t(off >> 8), -1, 0};
        if (off & 1) { // virtual: the offset is into the vtable
          base.pdisp = 0;
          base.vdisp = int32_t(off >> 8);
          base.mdisp = 0;
        }
        c.bases.push_back(std::move(base));
      }
    }
  }
  // The functions from `v.addr` on.
  auto readSlots = [&](RttiVtable &v) {
    for (unsigned i = 0; i < 4096; ++i) {
      const uint64_t at = v.addr + uint64_t(i) * pb;
      auto f = rd.ptr(at);
      if (f && img.importedSlotAt(at))
        f = 0;
      else if (!f || !rd.code(*f))
        break;
      v.slots.push_back(*f);
    }
  };
  // Vtables: groups of { offset to top, typeinfo, functions... }.
  for (auto &[addr, sym] : img.symbolList()) {
    llvm::StringRef s(sym);
    if (!s.starts_with("_ZTV"))
      continue;
    std::string n = itaniumName(s, "vtable for ");
    auto it = byName.find(n);
    if (n.empty())
      continue;
    if (it == byName.end()) {
      RttiClass c;
      c.name = n;
      c.decorated = s.drop_front(4).str();
      it = byName.emplace(n, std::move(c)).first;
    }
    RttiClass &c = it->second;
    uint64_t p = addr;
    std::optional<uint64_t> ti;
    for (unsigned g = 0; g < 64; ++g) {
      auto top = rd.uint(p, pb);
      auto t = rd.ptr(p + pb);
      if (!top || !t)
        break;
      if (g == 0)
        ti = *t;
      else if (*t != *ti)
        break;
      RttiVtable v;
      v.addr = p + 2 * pb;
      int64_t off = pb == 8 ? int64_t(*top) : int64_t(int32_t(*top));
      v.offset = uint32_t(-off);
      readSlots(v);
      if (v.offset)
        for (const RttiBase &b : c.bases)
          if (!b.isVirtual() && uint32_t(b.mdisp) == v.offset)
            v.forBase = b.name;
      p = v.addr + uint64_t(v.slots.size()) * pb;
      if (v.slots.empty()) // no functions: the table ends (or is not one)
        break;
      c.vtables.push_back(std::move(v));
    }
  }
  // Without symbols: { offset to top (0 or less), type info, functions }.
  std::map<uint64_t, RttiClass *> bare;
  for (auto &[a, n] : tiName)
    if (RttiClass &c = byName[n]; c.vtables.empty())
      bare[a] = &c;
  if (!bare.empty())
    for (const BinaryImage::Segment &sg : img.segments()) {
      if (sg.executable)
        continue;
      for (uint64_t a = (sg.addr + pb - 1) & ~uint64_t(pb - 1);
           a + 3 * pb <= sg.addr + sg.bytes.size(); a += pb) {
        auto t = rd.ptr(a + pb);
        auto it = t ? bare.find(*t) : bare.end();
        if (it == bare.end())
          continue;
        const uint64_t raw = rd.ptr(a).value_or(1);
        const int64_t top = pb == 8 ? int64_t(raw) : int64_t(int32_t(raw));
        if (top > 0 || top < -(int64_t(1) << 24) || top % int(pb) || img.dataImports().count(a))
          continue;
        RttiVtable v;
        v.addr = a + 2 * pb;
        v.offset = uint32_t(-top);
        readSlots(v);
        if (v.slots.empty() || llvm::all_of(v.slots, [](uint64_t f) { return !f; }))
          continue;
        if (v.offset)
          for (const RttiBase &b : it->second->bases)
            if (!b.isVirtual() && uint32_t(b.mdisp) == v.offset)
              v.forBase = b.name;
        it->second->vtables.push_back(std::move(v));
      }
    }
  for (auto &[n, c] : byName)
    if (c.typeInfo || !c.vtables.empty())
      out.push_back(std::move(c));
}

} // namespace

std::vector<RttiClass> service::parseRtti(const BinaryImage &image) {
  std::vector<RttiClass> out;
  if (image.isPE())
    msvc(image, out);
  else
    itanium(image, out);
  llvm::sort(out, [](auto &x, auto &y) {
    return x.name != y.name ? x.name < y.name : x.typeInfo < y.typeInfo;
  });
  return out;
}

std::string service::rttiIdentifier(llvm::StringRef name) {
  std::string out;
  for (char c : name) {
    if (std::isalnum((unsigned char)c) || c == '_')
      out += c;
    else if (!out.empty() && out.back() != '_')
      out += '_';
  }
  while (!out.empty() && out.back() == '_' && name.size() && name.back() != '_')
    out.pop_back();
  if (!out.empty() && std::isdigit((unsigned char)out[0]))
    out.insert(out.begin(), '_');
  return out;
}

RttiInfo service::buildRttiInfo(const BinaryImage &image) {
  RttiInfo r;
  r.classes = parseRtti(image);
  for (size_t ci = 0; ci < r.classes.size(); ++ci) {
    const RttiClass &c = r.classes[ci];
    if (c.typeInfo)
      r.labels.emplace(c.typeInfo, c.name + (image.isPE() ? "::RTTI_Type_Descriptor" : "::typeinfo"));
    for (unsigned vi = 0; vi < c.vtables.size(); ++vi) {
      const RttiVtable &v = c.vtables[vi];
      std::string n = c.name + "::vftable";
      if (!v.forBase.empty())
        n += "_for_" + v.forBase;
      else if (v.offset)
        n += "_" + std::to_string(v.offset);
      r.labels.emplace(v.addr, n);
      if (v.locator)
        r.labels.emplace(v.locator, c.name + "::RTTI_Complete_Object_Locator" +
                                        (v.offset ? "_" + std::to_string(v.offset) : ""));
      r.tableAt.emplace(v.addr, std::make_pair(ci, vi));
      for (unsigned i = 0; i < v.slots.size(); ++i)
        if (v.slots[i])
          r.slotsOf[v.slots[i]].push_back({ci, vi, i});
    }
  }
  // Bases of bases (Itanium type infos give the direct ones only).
  {
    std::set<std::string> several;
    for (size_t ci = 0; ci < r.classes.size(); ++ci)
      if (!r.byName.emplace(r.classes[ci].name, ci).second)
        several.insert(r.classes[ci].name);
    for (const std::string &n : several)
      r.byName.erase(n);
  }
  r.ancestors.resize(r.classes.size());
  r.derived.resize(r.classes.size());
  for (size_t ci = 0; ci < r.classes.size(); ++ci) {
    std::vector<RttiInfo::Ancestor> work{{ci, 0u}};
    std::set<std::pair<size_t, std::optional<uint32_t>>> seen;
    while (!work.empty() && seen.size() < 4096) {
      RttiInfo::Ancestor at = work.back();
      work.pop_back();
      // (MSVC lists all of them with their offsets in the whole object.)
      if (image.isPE() && at.cls != ci)
        continue;
      for (const RttiBase &b : r.classes[at.cls].bases) {
        auto bi = r.byName.find(b.name);
        if (bi == r.byName.end() || bi->second == ci)
          continue;
        std::optional<uint32_t> off;
        if (at.offset && !b.isVirtual())
          off = *at.offset + uint32_t(b.mdisp);
        if (!seen.insert({bi->second, off}).second)
          continue;
        r.ancestors[ci].push_back({bi->second, off});
        work.push_back({bi->second, off});
      }
    }
    std::set<size_t> bases;
    for (const RttiInfo::Ancestor &a : r.ancestors[ci])
      bases.insert(a.cls);
    for (size_t b : bases)
      r.derived[b].push_back(ci);
  }
  for (auto &[fn, slots] : r.slotsOf) {
    std::string n = image.symbolAt(fn).value_or("");
    if (auto t = image.importThunks().find(fn); t != image.importThunks().end())
      n = t->second;
    if (n.find("_purecall") != std::string::npos || n.find("__cxa_pure_virtual") != std::string::npos)
      r.pureStubs.insert(fn);
  }
  // Placeholder names: the most basic class holding the method, when every
  // other holder derives from it; its slot there (the primary table first).
  for (auto &[fn, slots] : r.slotsOf) {
    const RttiInfo::Slot *best = nullptr;
    for (const RttiInfo::Slot &s : slots) {
      if (!best) {
        best = &s;
        continue;
      }
      const RttiClass &c = r.classes[s.cls], &b = r.classes[best->cls];
      if (r.ancestors[s.cls].size() < r.ancestors[best->cls].size() ||
          (s.cls == best->cls && c.vtables[s.vtable].offset < b.vtables[best->vtable].offset))
        best = &s;
    }
    const RttiClass &intro = r.classes[best->cls];
    bool family = true;
    for (const RttiInfo::Slot &s : slots) {
      if (s.cls == best->cls)
        continue;
      if (!r.isA(s.cls, best->cls)) {
        family = false;
        break;
      }
    }
    // (a secondary table's slots: "Foo::Base_M1", apart from Foo's own)
    if (family) {
      const RttiVtable &v = intro.vtables[best->vtable];
      std::string sub = v.offset == 0 ? "" : !v.forBase.empty() ? rttiIdentifier(v.forBase) + "_"
                                                                : "at" + std::to_string(v.offset) + "_";
      r.methodNames.emplace(fn, intro.name + "::" + sub + "M" + std::to_string(best->slot));
    }
  }
  return r;
}

std::shared_ptr<const RttiInfo> service::rttiInfo(const BinaryImage &image) {
  return image.analysis<RttiInfo>(
      [&] { return std::make_shared<RttiInfo>(buildRttiInfo(image)); });
}

std::optional<size_t> RttiInfo::find(llvm::StringRef name) const {
  auto it = byName.find(name.str());
  return it == byName.end() ? std::nullopt : std::optional<size_t>(it->second);
}

bool RttiInfo::isA(size_t cls, size_t base) const {
  return cls == base ||
         llvm::any_of(ancestors[cls], [&](const Ancestor &a) { return a.cls == base; });
}

bool RttiInfo::polymorphic(size_t cls) const {
  return llvm::any_of(classes[cls].vtables, [](const RttiVtable &v) { return v.offset == 0; });
}

std::optional<size_t> RttiInfo::classOfMethod(uint64_t fn) const {
  auto it = slotsOf.find(fn);
  if (it == slotsOf.end() || pureStubs.count(fn))
    return std::nullopt;
  std::optional<size_t> best;
  for (const Slot &s : it->second) {
    const RttiVtable &t = classes[s.cls].vtables[s.vtable];
    size_t c = s.cls;
    if (t.offset) {
      auto b = find(t.forBase);
      if (!b)
        return std::nullopt; // a subobject of an unknown base
      c = *b;
    }
    if (!best || ancestors[c].size() < ancestors[*best].size())
      best = c;
  }
  // One function in unrelated classes (identical code folded) has no class.
  for (const Slot &s : it->second)
    if (!isA(s.cls, *best))
      return std::nullopt;
  return best;
}

std::vector<uint64_t> RttiInfo::targets(size_t cls, uint32_t offset, unsigned slot,
                                        bool exact) const {
  std::vector<uint64_t> out;
  auto add = [&](size_t c, uint32_t off) {
    bool any = false;
    for (const RttiVtable &v : classes[c].vtables) {
      if (v.offset != off)
        continue;
      if (slot >= v.slots.size())
        return false;
      any = true;
      if (uint64_t f = v.slots[slot]; f && !pureStubs.count(f) && !llvm::is_contained(out, f))
        out.push_back(f);
    }
    return any;
  };
  // An abstract class's own table is not always there.
  if (!add(cls, offset) && (exact || !classes[cls].vtables.empty()))
    return {};
  if (!exact)
    for (size_t d : derived[cls])
      for (const Ancestor &a : ancestors[d])
        if (a.cls == cls && (!a.offset || !add(d, *a.offset + offset))) {
          // (a derived class without a table is abstract as well)
          if (!a.offset || !classes[d].vtables.empty())
            return {};
        }
  return out;
}
