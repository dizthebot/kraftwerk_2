//===- Prototypes.cpp - C prototypes and types from system headers --------===//
//
// A view of the platform TypeLibrary (data/types): entries are converted
// to the lifter's CType / Prototype / RecordType on first use.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/Prototypes.h"
#include "llvm/ADT/StringExtras.h"
#include "kraftwerk/Service/TypeLibrary.h"
#include "kraftwerk/Target/BPF/BTF.h"
#include "kraftwerk/Target/BPF/Helpers.h"

#include <map>
#include "kraftwerk/Service/JNI.h"

#include "llvm/Demangle/Demangle.h"
#include "llvm/Demangle/MicrosoftDemangle.h"
#include "llvm/Demangle/MicrosoftDemangleNodes.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"

#include <mutex>

using namespace kraftwerk;
using namespace kraftwerk::service;
namespace json = llvm::json;

namespace {

/// The lifter's view of a type expression: as written, with its class and
/// size. `decay`: arrays and functions as parameters are pointers.
CType ctypeOf(const TypeLibrary &lib, const json::Value &t, bool decay) {
  CType c;
  c.spelling = lib.spell(t);
  TypeLibrary::Layout l = lib.layout(t);
  using L = TypeLibrary::Layout;
  c.cls = l.cls == L::FP ? CType::FP
          : l.cls == L::Record ? CType::Record
          : l.cls == L::Void ? CType::Void
                             : CType::Int;
  c.pointer = l.cls == L::Pointer || l.cls == L::Array || l.cls == L::Function;
  c.size = l.cls == L::Pointer || l.cls == L::Function || (decay && l.cls == L::Array)
               ? lib.pointerSize()
               : unsigned(l.size);
  return c;
}

/// Fields of a record; inline record members are flattened (named ones as
/// "Misc.VirtualSize", anonymous ones under their own names).
void addFields(const TypeLibrary &lib, const json::Object &rec, const std::string &prefix,
               int64_t baseBits, std::vector<RecordField> &out) {
  const json::Array *fs = rec.getArray("fields");
  if (!fs)
    return;
  for (const json::Value &fv : *fs) {
    const json::Array *f = fv.getAsArray();
    if (!f || f->size() < 3)
      continue;
    std::string name = (*f)[0].getAsString().value_or("").str();
    const json::Value &t = (*f)[1];
    int64_t off = (*f)[2].getAsInteger().value_or(-1);
    int64_t bits = off < 0 || baseBits < 0 ? -1 : baseBits + off;
    const json::Object *o = t.getAsObject();
    const json::Object *inner = !o                     ? nullptr
                                : o->getObject("struct") ? o->getObject("struct")
                                                         : o->getObject("union");
    if (inner) {
      addFields(lib, *inner, name.empty() ? prefix : prefix + name + ".", bits, out);
      continue;
    }
    // A named record by value: its fields under this one's name.
    if (!name.empty() && t.getAsString()) {
      const json::Value *r = lib.resolve(t);
      const json::Object *ro = r ? r->getAsObject() : nullptr;
      const json::Object *body = !ro                     ? nullptr
                                 : ro->getObject("struct") ? ro->getObject("struct")
                                                           : ro->getObject("union");
      if (body && body->getArray("fields") && !body->getArray("fields")->empty()) {
        addFields(lib, *body, prefix + name + ".", bits, out);
        continue;
      }
    }
    RecordField fd{prefix + name, ctypeOf(lib, t, false), bits};
    // An array: element size and count, for "name[3]".
    if (const json::Object *a = o; a && a->get("array"))
      if (auto n = a->getInteger("n"); n && *n > 0) {
        uint64_t es = lib.layout(*a->get("array")).size;
        if (es)
          fd.elemSize = unsigned(es), fd.count = unsigned(*n);
        // Records as elements: their fields, relative to the element.
        const json::Value *r = lib.resolve(*a->get("array"));
        const json::Object *ro = r ? r->getAsObject() : nullptr;
        if (const json::Object *body = !ro                     ? nullptr
                                       : ro->getObject("struct") ? ro->getObject("struct")
                                                                 : ro->getObject("union"))
          addFields(lib, *body, "", 0, fd.elemFields);
      }
    out.push_back(fd);
  }
}

/// "kernel32.dll!Sleep", "__imp_Sleep", "Sleep@4" -> "Sleep".
llvm::StringRef plainName(llvm::StringRef name) {
  if (size_t bang = name.rfind('!'); bang != llvm::StringRef::npos)
    name = name.substr(bang + 1);
  name.consume_front("__imp_");
  return name;
}

} // namespace

std::string Prototype::text() const {
  // Constructors and destructors (a member without return type) show none.
  std::string s = ret.spelling.empty() ? (hasThis || retUnknown ? "" : "void ") : ret.spelling + " ";
  s += name + "(";
  // `this` and the hidden return pointer are implied by the C++ syntax.
  size_t first = (hasThis ? 1 : 0) + (hiddenReturn ? 1 : 0);
  for (size_t i = first; i < params.size(); ++i) {
    if (i > first)
      s += ", ";
    s += params[i].second.spelling;
    if (!params[i].first.empty())
      s += " " + params[i].first;
  }
  if (variadic)
    s += params.size() == first ? "..." : ", ...";
  else if (params.size() == first && !hasThis && !hiddenReturn)
    s += "void";
  return s + ")";
}

std::string RecordType::fieldAt(int64_t offset) const { return fieldAt(fields, offset); }

std::string RecordType::fieldAt(int64_t offset, unsigned bytes) const {
  if (bytes) {
    // A non-pointer member of exactly the access's size, preferred (a 4-byte
    // read of a {uint32 a; ...} union picks `a`, not an 8-byte pointer there).
    for (const RecordField &f : fields)
      if (f.bitOffset == offset * 8 && !f.name.empty() && !f.count && f.type.size == bytes &&
          !f.type.pointer)
        return f.name;
    // Else a pointer member of that size: an 8-byte read of a union whose only
    // 8-byte member there is a pointer (TEE_Param: `memref.buffer`, not `value.a`).
    for (const RecordField &f : fields)
      if (f.bitOffset == offset * 8 && !f.name.empty() && !f.count && f.type.size == bytes &&
          f.type.pointer)
        return f.name;
  }
  return fieldAt(fields, offset);
}

std::optional<std::pair<std::string, int64_t>> RecordType::containingField(int64_t offset) const {
  // The first one listed: of union members over the same bytes, the
  // declared first (the whole word, not a bit-field inside it).
  for (const RecordField &f : fields) {
    if (f.name.empty() || f.count || f.bitOffset < 0 || f.bitOffset % 8 || !f.type.size)
      continue;
    int64_t start = f.bitOffset / 8;
    if (offset > start && offset < start + int64_t(f.type.size))
      return std::make_pair(f.name, offset - start);
  }
  return std::nullopt;
}

std::string RecordType::fieldAt(const std::vector<RecordField> &fields, int64_t offset) {
  std::string exact;
  for (const RecordField &f : fields)
    if (f.bitOffset == offset * 8 && !f.name.empty())
      exact = f.name;
  // An array of records at its start: its first element's first field.
  for (const RecordField &f : fields)
    if (f.name == exact && f.count && !f.elemFields.empty())
      if (std::string in = fieldAt(f.elemFields, 0); !in.empty())
        return exact + "[0]." + in;
  if (!exact.empty() || offset < 0)
    return exact;
  for (const RecordField &f : fields) {
    if (!f.count || f.bitOffset < 0 || f.bitOffset % 8 || f.name.empty())
      continue;
    int64_t rel = offset - f.bitOffset / 8;
    if (rel <= 0 || rel >= int64_t(f.elemSize) * f.count)
      continue;
    std::string elem = f.name + "[" + std::to_string(rel / f.elemSize) + "]";
    int64_t inner = rel % f.elemSize;
    if (!f.elemFields.empty()) {
      if (std::string in = fieldAt(f.elemFields, inner); !in.empty())
        return elem + "." + in;
    } else if (inner == 0) {
      return elem;
    }
  }
  return "";
}

std::string RecordType::text() const {
  std::string s = (isUnion ? "union " : "struct ") + name + " { // " +
                  std::to_string(size) + " bytes\n";
  for (const RecordField &f : fields) {
    // A C declarator: "int [5]" f -> "int f[5]", "T *" p -> "T *p".
    llvm::StringRef sp(f.type.spelling);
    size_t br = sp.find('[');
    llvm::StringRef base = sp.substr(0, br).rtrim(), dims = br == llvm::StringRef::npos ? "" : sp.substr(br);
    s += "  " + base.str() + (base.ends_with("*") ? "" : " ") + f.name + dims.str() + ";";
    if (f.bitOffset >= 0) {
      s += " // +" + llvm::formatv("{0:x}", f.bitOffset / 8).str();
      if (f.bitOffset % 8)
        s += llvm::formatv(" bit {0}", f.bitOffset % 8).str();
    }
    s += "\n";
  }
  return s + "};";
}

const PrototypeDB &PrototypeDB::forLibrary(llvm::StringRef name) {
  static std::mutex m;
  static std::map<std::string, std::unique_ptr<PrototypeDB>, std::less<>> dbs;
  std::lock_guard<std::mutex> g(m);
  auto &slot = dbs[name.str()];
  if (!slot) {
    slot.reset(new PrototypeDB());
    slot->lib = TypeLibrary::get(name);
    if (!slot->lib) {
      const char *fallback = name.starts_with("windows-") ? "windows-x64"
                             : name.ends_with("-arm")     ? "linux-x86"
                                                          : "linux-x64";
      slot->lib = TypeLibrary::get(fallback);
    }
  }
  return *slot;
}

const PrototypeDB &PrototypeDB::forImage(const BinaryImage &image) {
  return forLibrary(typeLibraryName(image));
}

const PrototypeDB &PrototypeDB::forConvention(x86::Convention conv) {
  return forLibrary(conv == x86::Convention::Win64 ? "windows-x64" : "linux-x64");
}

std::optional<Prototype> PrototypeDB::libraryFunction(llvm::StringRef name) const {
  if (!lib)
    return std::nullopt;
  std::lock_guard<std::mutex> g(cacheMu);
  if (auto it = functionCache.find(name); it != functionCache.end())
    return it->second;
  std::optional<Prototype> out;
  if (const json::Object *f = lib->entry(TypeLibrary::Func, name)) {
    Prototype p;
    p.name = name.str();
    const json::Value *ret = f->get("ret");
    p.ret = ret ? ctypeOf(*lib, *ret, true) : CType{"void", CType::Void, 0, false};
    p.variadic = f->getBoolean("variadic").value_or(false);
    p.source = lib->name() + " headers";
    if (const json::Array *ps = f->getArray("params"))
      for (const json::Value &pv : *ps)
        if (const json::Object *po = pv.getAsObject())
          if (const json::Value *t = po->get("type"))
            p.params.push_back({po->getString("name").value_or("").str(), ctypeOf(*lib, *t, true)});
    out = std::move(p);
  }
  functionCache.emplace(name.str(), out);
  return out;
}

std::optional<Prototype> PrototypeDB::functionAt(uint64_t addr) const {
  if (!lib || !lib->baseLibrary())
    return std::nullopt;
  const json::Object *a = lib->entry(TypeLibrary::Applied, "func:" + llvm::utohexstr(addr, true));
  const json::Object *f = a ? a->getObject("func") : nullptr;
  if (!f)
    return std::nullopt;
  Prototype p;
  p.name = f->getString("name").value_or("").str();
  const json::Value *ret = f->get("ret");
  p.ret = ret ? ctypeOf(*lib, *ret, true) : CType{"void", CType::Void, 0, false};
  p.variadic = f->getBoolean("variadic").value_or(false);
  p.source = lib->origin(TypeLibrary::Applied, "func:" + llvm::utohexstr(addr, true)).str();
  if (const json::Array *ps = f->getArray("params"))
    for (const json::Value &pv : *ps)
      if (const json::Object *po = pv.getAsObject())
        if (const json::Value *t = po->get("type"))
          p.params.push_back({po->getString("name").value_or("").str(), ctypeOf(*lib, *t, true)});
  return p;
}

static std::vector<PrototypeDB::AppliedVar> appliedVars(const PrototypeDB &db,
                                                        const TypeLibrary *lib,
                                                        const std::string &prefix) {
  std::vector<PrototypeDB::AppliedVar> out;
  if (!lib || !lib->baseLibrary())
    return out;
  for (const std::string &name : lib->names(TypeLibrary::Applied, prefix, ~0u)) {
    const json::Object *a = lib->entry(TypeLibrary::Applied, name);
    const json::Value *t = a ? a->get("type") : nullptr;
    if (!t)
      continue;
    PrototypeDB::AppliedVar v;
    llvm::StringRef rest = llvm::StringRef(name).drop_front(prefix.size());
    if (llvm::StringRef(prefix).starts_with("global:")) {
      if (rest.getAsInteger(16, v.addr))
        continue;
    } else if (llvm::StringRef(prefix).starts_with("var:")) {
      v.key = rest.str();
    } else {
      bool neg = rest.consume_front("-");
      uint64_t off = 0;
      if (rest.getAsInteger(16, off))
        continue;
      v.offset = neg ? -int64_t(off) : int64_t(off);
    }
    v.type = lib->spell(*t);
    v.size = unsigned(lib->layout(*t).size);
    v.var = a->getString("var").value_or("").str();
    // A record by name, or through typedefs.
    if (auto s = t->getAsString())
      v.rec = db.recordForType(*s);
    out.push_back(std::move(v));
  }
  return out;
}

std::vector<PrototypeDB::AppliedVar> PrototypeDB::appliedGlobals() const {
  return appliedVars(*this, lib, "global:");
}

std::vector<PrototypeDB::AppliedVar> PrototypeDB::appliedLocals(uint64_t func) const {
  return appliedVars(*this, lib, "local:" + llvm::utohexstr(func, true) + ":");
}

std::vector<PrototypeDB::AppliedVar> PrototypeDB::appliedTemps(uint64_t func) const {
  return appliedVars(*this, lib, "var:" + llvm::utohexstr(func, true) + ":");
}

/// The ARM EABI run-time helpers (division, 64-bit arithmetic, soft-float,
/// memory) that armeabi code calls; the C library headers do not declare
/// them. Sizes are ARM's (int, long and pointers 4 bytes).
static std::optional<Prototype> aeabiPrototype(llvm::StringRef name) {
  static const std::map<std::string, Prototype> table = [] {
    std::map<std::string, Prototype> t;
    CType i{"int", CType::Int, 4, false}, u{"unsigned int", CType::Int, 4, false},
        ll{"long long", CType::Int, 8, false},
        ull{"unsigned long long", CType::Int, 8, false},
        d{"double", CType::FP, 8, false}, f{"float", CType::FP, 4, false},
        vp{"void *", CType::Int, 4, true}, cvp{"const void *", CType::Int, 4, true},
        sz{"size_t", CType::Int, 4, false}, v{"void", CType::Void, 0, false};
    auto add = [&](const char *n, CType ret,
                   std::vector<std::pair<std::string, CType>> ps) {
      Prototype p;
      p.name = n;
      p.ret = ret;
      p.params = std::move(ps);
      p.source = "ARM run-time ABI";
      t[n] = p;
    };
    add("__aeabi_idiv", i, {{"numerator", i}, {"denominator", i}});
    add("__aeabi_uidiv", u, {{"numerator", u}, {"denominator", u}});
    // {quotient, remainder} in r0, r1: the quotient.
    add("__aeabi_idivmod", i, {{"numerator", i}, {"denominator", i}});
    add("__aeabi_uidivmod", u, {{"numerator", u}, {"denominator", u}});
    add("__aeabi_ldivmod", ll, {{"numerator", ll}, {"denominator", ll}});
    add("__aeabi_uldivmod", ull, {{"numerator", ull}, {"denominator", ull}});
    add("__aeabi_lmul", ll, {{"a", ll}, {"b", ll}});
    for (const char *n : {"__aeabi_llsl", "__aeabi_llsr", "__aeabi_lasr"})
      add(n, ll, {{"value", ll}, {"shift", i}});
    for (const char *n : {"__aeabi_memcpy", "__aeabi_memcpy4", "__aeabi_memcpy8",
                          "__aeabi_memmove", "__aeabi_memmove4",
                          "__aeabi_memmove8"})
      add(n, v, {{"dest", vp}, {"src", cvp}, {"n", sz}});
    // Note the order: dest, n, c.
    for (const char *n : {"__aeabi_memset", "__aeabi_memset4", "__aeabi_memset8"})
      add(n, v, {{"dest", vp}, {"n", sz}, {"c", i}});
    for (const char *n : {"__aeabi_memclr", "__aeabi_memclr4", "__aeabi_memclr8"})
      add(n, v, {{"dest", vp}, {"n", sz}});
    for (const char *n : {"__aeabi_dadd", "__aeabi_dsub", "__aeabi_drsub",
                          "__aeabi_dmul", "__aeabi_ddiv"})
      add(n, d, {{"a", d}, {"b", d}});
    for (const char *n : {"__aeabi_fadd", "__aeabi_fsub", "__aeabi_frsub",
                          "__aeabi_fmul", "__aeabi_fdiv"})
      add(n, f, {{"a", f}, {"b", f}});
    for (const char *n : {"__aeabi_dcmpeq", "__aeabi_dcmplt", "__aeabi_dcmple",
                          "__aeabi_dcmpge", "__aeabi_dcmpgt", "__aeabi_dcmpun"})
      add(n, i, {{"a", d}, {"b", d}});
    for (const char *n : {"__aeabi_fcmpeq", "__aeabi_fcmplt", "__aeabi_fcmple",
                          "__aeabi_fcmpge", "__aeabi_fcmpgt", "__aeabi_fcmpun"})
      add(n, i, {{"a", f}, {"b", f}});
    add("__aeabi_i2d", d, {{"a", i}});
    add("__aeabi_ui2d", d, {{"a", u}});
    add("__aeabi_l2d", d, {{"a", ll}});
    add("__aeabi_ul2d", d, {{"a", ull}});
    add("__aeabi_i2f", f, {{"a", i}});
    add("__aeabi_ui2f", f, {{"a", u}});
    add("__aeabi_l2f", f, {{"a", ll}});
    add("__aeabi_ul2f", f, {{"a", ull}});
    add("__aeabi_d2iz", i, {{"a", d}});
    add("__aeabi_d2uiz", u, {{"a", d}});
    add("__aeabi_d2lz", ll, {{"a", d}});
    add("__aeabi_d2ulz", ull, {{"a", d}});
    add("__aeabi_f2iz", i, {{"a", f}});
    add("__aeabi_f2uiz", u, {{"a", f}});
    add("__aeabi_f2lz", ll, {{"a", f}});
    add("__aeabi_f2ulz", ull, {{"a", f}});
    add("__aeabi_f2d", d, {{"a", f}});
    add("__aeabi_d2f", f, {{"a", d}});
    add("__aeabi_read_tp", vp, {});
    return t;
  }();
  auto it = table.find(name.str());
  if (it == table.end())
    return std::nullopt;
  return it->second;
}

/// Common Darwin / libdispatch / Blocks / Objective-C runtime entry points
/// absent from the bundled glibc and Win64 headers.
static std::optional<Prototype> darwinPrototype(llvm::StringRef name) {
  static const std::map<std::string, Prototype> table = [] {
    std::map<std::string, Prototype> t;
    CType v{"void", CType::Void, 0, false}, i{"int", CType::Int, 4, false},
        l{"long", CType::Int, 8, false}, ul{"unsigned long", CType::Int, 8, false},
        u64{"uint64_t", CType::Int, 8, false},
        vp{"void *", CType::Int, 8, true},
        cvp{"const void *", CType::Int, 8, true},
        cstr{"const char *", CType::Int, 8, true},
        vpp{"void **", CType::Int, 8, true};
    auto add = [&](const char *n, CType ret,
                   std::vector<std::pair<std::string, CType>> ps) {
      Prototype p;
      p.name = n;
      p.ret = ret;
      p.params = std::move(ps);
      p.source = "Darwin runtime";
      t[n] = p;
    };
    add("dispatch_main", v, {});
    add("dispatch_async", v, {{"queue", vp}, {"block", vp}});
    add("dispatch_sync", v, {{"queue", vp}, {"block", vp}});
    add("dispatch_barrier_async", v, {{"queue", vp}, {"block", vp}});
    add("dispatch_barrier_sync", v, {{"queue", vp}, {"block", vp}});
    add("dispatch_after", v, {{"when", u64}, {"queue", vp}, {"block", vp}});
    add("dispatch_once", v, {{"predicate", vp}, {"block", vp}});
    add("dispatch_queue_create", vp, {{"label", cstr}, {"attr", vp}});
    add("dispatch_get_global_queue", vp, {{"identifier", l}, {"flags", ul}});
    add("dispatch_semaphore_create", vp, {{"value", l}});
    add("dispatch_semaphore_wait", l, {{"dsema", vp}, {"timeout", u64}});
    add("dispatch_semaphore_signal", l, {{"dsema", vp}});
    add("dispatch_retain", v, {{"object", vp}});
    add("dispatch_release", v, {{"object", vp}});
    add("dispatch_time", u64, {{"when", u64}, {"delta", l}});
    add("_Block_object_assign", v, {{"dst", vp}, {"src", cvp}, {"flags", i}});
    add("_Block_object_dispose", v, {{"object", cvp}, {"flags", i}});
    add("_Block_copy", vp, {{"aBlock", cvp}});
    add("_Block_release", v, {{"aBlock", cvp}});
    add("objc_retain", vp, {{"obj", vp}});
    add("objc_release", v, {{"obj", vp}});
    add("objc_autorelease", vp, {{"obj", vp}});
    add("objc_autoreleaseReturnValue", vp, {{"obj", vp}});
    add("objc_retainAutoreleasedReturnValue", vp, {{"obj", vp}});
    add("objc_claimAutoreleasedReturnValue", vp, {{"obj", vp}});
    add("objc_autoreleasePoolPush", vp, {});
    add("objc_autoreleasePoolPop", v, {{"pool", vp}});
    add("objc_storeStrong", v, {{"location", vpp}, {"obj", vp}});
    add("objc_destroyWeak", v, {{"location", vpp}});
    add("objc_loadWeakRetained", vp, {{"location", vpp}});
    add("objc_initWeak", vp, {{"location", vpp}, {"val", vp}});
    add("objc_copyWeak", v, {{"to", vpp}, {"from", vpp}});
    add("objc_moveWeak", v, {{"to", vpp}, {"from", vpp}});
    return t;
  }();
  auto it = table.find(name.str());
  if (it != table.end())
    return it->second;
  if (name.starts_with("_")) {
    it = table.find(name.drop_front().str());
    if (it != table.end())
      return it->second;
  }
  return std::nullopt;
}

namespace {

std::mutex gExtraRecordsMu;
std::map<std::string, RecordType, std::less<>> gExtraRecords;

CType bpfKindToCType(char k) {
  switch (k) {
  case 'v': return {"void", CType::Void, 0, false};
  case 'p': return {"void *", CType::Int, 8, true};
  case 's': return {"const char *", CType::Int, 8, true};
  case 'l': return {"long", CType::Int, 8, false};
  case 'u': return {"uint64_t", CType::Int, 8, false};
  case 'i': return {"int", CType::Int, 4, false};
  case 'w': return {"uint32_t", CType::Int, 4, false};
  default: return {"uint64_t", CType::Int, 8, false};
  }
}

Prototype bpfHelperToPrototype(const bpf::HelperInfo &h) {
  Prototype p;
  p.name = h.name;
  p.ret = bpfKindToCType(h.retKind);
  p.variadic = h.variadic;
  p.source = "Linux BPF UAPI";
  llvm::SmallVector<llvm::StringRef, 6> names;
  if (h.argNames && *h.argNames)
    llvm::StringRef(h.argNames).split(names, ',');
  for (size_t i = 0; h.argKinds && h.argKinds[i]; ++i) {
    std::string nm = i < names.size() ? names[i].str()
                                      : ("arg" + std::to_string(i));
    p.params.push_back({std::move(nm), bpfKindToCType(h.argKinds[i])});
  }
  return p;
}

} // namespace

void kraftwerk::service::registerBtfTypes(const bpf::BtfInfo &btf) {
  if (!btf.valid)
    return;
  {
    std::lock_guard<std::mutex> g(gExtraRecordsMu);
    for (const auto &[name, st] : btf.structs) {
      RecordType r;
      r.name = name;
      r.isUnion = st.isUnion;
      r.size = st.size;
      for (const bpf::BtfField &f : st.fields) {
        RecordField rf;
        rf.name = f.name;
        rf.bitOffset = int64_t(f.bitOffset);
        rf.type.spelling = f.typeName;
        rf.type.cls = CType::Int;
        rf.type.size = f.byteSize ? f.byteSize : 8;
        rf.type.pointer = f.isPointer;
        r.fields.push_back(std::move(rf));
      }
      gExtraRecords[name] = std::move(r);
    }
  }
  for (const auto &[name, fn] : btf.funcs) {
    Prototype p;
    p.name = name;
    p.source = "BTF";
    if (fn.ret.isVoid) {
      p.ret = {"void", CType::Void, 0, false};
    } else {
      p.ret.spelling = fn.ret.typeName;
      p.ret.cls = CType::Int;
      p.ret.size = fn.ret.byteSize ? fn.ret.byteSize : 8;
      p.ret.pointer = fn.ret.isPointer;
    }
    for (const bpf::BtfParam &bp : fn.params) {
      CType ct;
      ct.spelling = bp.typeName;
      ct.cls = bp.isVoid ? CType::Void : CType::Int;
      ct.size = bp.byteSize ? bp.byteSize : 8;
      ct.pointer = bp.isPointer;
      p.params.push_back({bp.name, ct});
    }
    registerPrototype(p);
  }
}

std::optional<Prototype> PrototypeDB::function(llvm::StringRef name) const {
  llvm::StringRef plain = plainName(name);
  if (plain.starts_with("__aeabi_"))
    if (auto p = aeabiPrototype(plain))
      return p;
  if (plain.starts_with("bpf_"))
    if (const bpf::HelperInfo *h = bpf::lookupHelperByName(plain))
      return bpfHelperToPrototype(*h);
  if (auto p = darwinPrototype(plain))
    return p;
  // JNI entry points found in the binary or declared in the app's DEX.
  if (auto p = extraPrototype(plain))
    return p;
  if (plain.starts_with("?") || plain.starts_with("_Z")) {
    auto p = prototypeFromMangledName(plain);
    // Sizes of the platform: the Itanium path makes every integer
    // register-wide and both assume LP64 (pointers, references, long 8);
    // the library's sizes are C's (int 4; i386, 32-bit ARM and Windows).
    if (p && lib) {
      uint64_t ptr = lib->layout(json::Object{{"ptr", "void"}}).size;
      auto fix = [&](CType &c) {
        llvm::StringRef sp = llvm::StringRef(c.spelling).trim();
        if (c.pointer || sp.ends_with("*") || sp.ends_with("&")) {
          if (ptr)
            c.size = unsigned(ptr);
          return;
        }
        if (c.cls == CType::Int && lib->definition(sp))
          if (auto lay = lib->layout(json::Value(sp.str())); lay.size && lay.cls == TypeLibrary::Layout::Int)
            c.size = unsigned(lay.size);
      };
      if (!p->retUnknown) // (a placeholder: the full register)
        fix(p->ret);
      for (auto &[n, t] : p->params)
        fix(t);
    }
    return p;
  }
  if (auto p = libraryFunction(plain))
    return p;
  // stdcall-decorated or underscore-prefixed spellings.
  llvm::StringRef base = plain.split('@').first;
  if (auto p = libraryFunction(base))
    return p;
  if (base.consume_front("_"))
    return libraryFunction(base);
  return std::nullopt;
}

const RecordType *PrototypeDB::record(llvm::StringRef name) const {
  {
    std::lock_guard<std::mutex> g(gExtraRecordsMu);
    if (auto it = gExtraRecords.find(name); it != gExtraRecords.end())
      return &it->second;
  }
  if (!lib)
    return nullptr;
  llvm::StringRef plain = name.trim();
  plain.consume_front("struct ");
  plain.consume_front("union ");
  std::lock_guard<std::mutex> g(cacheMu);
  if (auto it = recordCache.find(plain); it != recordCache.end())
    return it->second ? &*it->second : nullptr;
  std::optional<RecordType> out;
  // A typedef ("STARTUPINFOW") or a tag ("_STARTUPINFOW", spelled
  // "struct _STARTUPINFOW" in the library).
  for (std::string cand : {plain.str(), "struct " + plain.str(), "union " + plain.str()}) {
    if (!lib->definition(cand))
      continue;
    const json::Value *r = lib->resolve(json::Value(cand));
    const json::Object *o = r ? r->getAsObject() : nullptr;
    if (!o)
      continue;
    for (const char *kw : {"struct", "union"})
      if (const json::Object *rec = o->getObject(kw)) {
        RecordType rt;
        rt.name = plain.str();
        rt.isUnion = llvm::StringRef(kw) == "union";
        rt.size = unsigned(rec->getInteger("size").value_or(0));
        rt.align = unsigned(rec->getInteger("align").value_or(0));
        addFields(*lib, *rec, "", 0, rt.fields);
        out = std::move(rt);
        break;
      }
    if (out)
      break;
  }
  auto &slot = recordCache[plain.str()];
  slot = std::move(out);
  return slot ? &*slot : nullptr;
}

std::optional<CType> PrototypeDB::typedefOf(llvm::StringRef name) const {
  if (!lib)
    return std::nullopt;
  const json::Value *d = lib->definition(name);
  const json::Object *o = d ? d->getAsObject() : nullptr;
  if (!o || !o->get("typedef"))
    return std::nullopt;
  json::Value t(name.str());
  CType c = ctypeOf(*lib, t, false);
  c.spelling = lib->canonicalSpelling(t);
  return c;
}

const RecordType *PrototypeDB::recordForType(llvm::StringRef name,
                                             bool throughPointer) const {
  std::string cur = name.str();
  for (int depth = 0; depth < 16; ++depth) {
    llvm::StringRef s = llvm::StringRef(cur).trim();
    s.consume_front("const ");
    s.consume_front("struct ");
    s.consume_front("union ");
    s = s.trim();
    if (throughPointer && s.ends_with("*")) {
      s = s.drop_back().trim();
      throughPointer = false;
    }
    if (const RecordType *r = record(s))
      return r;
    auto t = typedefOf(s);
    if (!t || t->spelling == s)
      return nullptr;
    cur = t->spelling;
  }
  return nullptr;
}

const std::vector<std::pair<std::string, int64_t>> *
PrototypeDB::enumConstants(llvm::StringRef name) const {
  if (!lib)
    return nullptr;
  std::lock_guard<std::mutex> g(cacheMu);
  if (auto it = enumCache.find(name); it != enumCache.end())
    return it->second ? &*it->second : nullptr;
  std::optional<std::vector<std::pair<std::string, int64_t>>> out;
  auto take = [&](const json::Array *vs) {
    if (!vs)
      return;
    out.emplace();
    for (const json::Value &vv : *vs)
      if (const json::Array *v = vv.getAsArray(); v && v->size() == 2)
        out->push_back({(*v)[0].getAsString().value_or("").str(),
                        (*v)[1].getAsInteger().value_or(0)});
  };
  // An enum type (typedef or tag), else a constant set (FILE_SHARE_MODE).
  for (std::string cand : {name.str(), "enum " + name.str()}) {
    if (!lib->definition(cand))
      continue;
    const json::Value *r = lib->resolve(json::Value(cand));
    const json::Object *o = r ? r->getAsObject() : nullptr;
    if (const json::Object *e = o ? o->getObject("enum") : nullptr) {
      take(e->getArray("values"));
      break;
    }
  }
  if (!out)
    if (const json::Object *c = lib->entry(TypeLibrary::Consts, name))
      take(c->getArray("values"));
  auto &slot = enumCache[name.str()];
  slot = std::move(out);
  return slot ? &*slot : nullptr;
}

std::vector<std::string> PrototypeDB::search(llvm::StringRef prefix,
                                             unsigned limit) const {
  std::vector<std::string> out;
  if (!lib)
    return out;
  for (TypeLibrary::Kind k : {TypeLibrary::Func, TypeLibrary::Type})
    for (std::string &n : lib->names(k, prefix, limit - unsigned(out.size())))
      out.push_back(std::move(n));
  return out;
}

//===----------------------------------------------------------------------===//
// C++ manglings
//===----------------------------------------------------------------------===//

namespace {

using namespace llvm::ms_demangle;

CType msType(TypeNode *t) {
  CType c;
  if (!t)
    return c;
  c.spelling = t->toString();
  if (t->kind() == NodeKind::PrimitiveType) {
    switch (static_cast<PrimitiveTypeNode *>(t)->PrimKind) {
    case PrimitiveKind::Void: c.cls = CType::Void; break;
    case PrimitiveKind::Float: c.cls = CType::FP; c.size = 4; break;
    case PrimitiveKind::Double:
    case PrimitiveKind::Ldouble: c.cls = CType::FP; c.size = 8; break;
    case PrimitiveKind::Bool:
    case PrimitiveKind::Char:
    case PrimitiveKind::Schar:
    case PrimitiveKind::Uchar:
    case PrimitiveKind::Char8: c.size = 1; break;
    case PrimitiveKind::Short:
    case PrimitiveKind::Ushort:
    case PrimitiveKind::Char16:
    case PrimitiveKind::Wchar: c.size = 2; break;
    case PrimitiveKind::Int64:
    case PrimitiveKind::Uint64:
    case PrimitiveKind::Nullptr: c.size = 8; break;
    default: c.size = 4; break;
    }
  } else if (t->kind() == NodeKind::TagType) {
    // A class or struct by value: its size is not in the mangling.
    c.cls = CType::Record;
    auto *tag = static_cast<TagTypeNode *>(t);
    if (tag->Tag == TagKind::Enum) {
      c.cls = CType::Int;
      c.size = 4;
    }
  } else {
    c.size = 8; // pointers, references, member pointers
    c.pointer = t->kind() == NodeKind::PointerType;
  }
  return c;
}

std::optional<Prototype> fromMicrosoft(llvm::StringRef name) {
  Demangler d;
  std::string_view sv(name.data(), name.size());
  SymbolNode *sym = d.parse(sv);
  if (d.Error || !sym || sym->kind() != NodeKind::FunctionSymbol)
    return std::nullopt;
  FunctionSignatureNode *sig = static_cast<FunctionSymbolNode *>(sym)->Signature;
  if (!sig || (sig->FunctionClass & FC_NoParameterList))
    return std::nullopt;
  Prototype p;
  auto *fsym = static_cast<FunctionSymbolNode *>(sym);
  p.name = fsym->Name ? fsym->Name->toString(OF_NoCallingConvention)
                      : sym->toString(OF_NoCallingConvention);
  p.source = "msvc mangling";
  p.ret = msType(sig->ReturnType);
  if (!sig->ReturnType) { // constructors and destructors: no return type
    p.ret.cls = CType::Void;
    p.ret.spelling.clear();
  }
  p.variadic = sig->IsVariadic;
  bool member = !(sig->FunctionClass & FC_Global) &&
                !(sig->FunctionClass & FC_Static);
  if (member) {
    p.hasThis = true;
    // `this` points to the class: the qualified name up to the method.
    llvm::StringRef qn(p.name);
    size_t colons = qn.rfind("::");
    std::string cls = colons == llvm::StringRef::npos ? "" : qn.take_front(colons).str();
    p.params.push_back({"this", CType{cls.empty() ? "void *" : cls + " *", CType::Int, 8, true}});
  }
  // A class returned by value comes back through a hidden pointer (always
  // for member functions; free functions return small PODs in rax, which
  // this overestimates by one argument).
  if (p.ret.cls == CType::Record) {
    p.hiddenReturn = true;
    p.params.push_back({"__return", CType{p.ret.spelling + " *", CType::Int, 8, true}});
  }
  if (sig->Params)
    for (size_t i = 0; i < sig->Params->Count; ++i) {
      Node *n = sig->Params->Nodes[i];
      CType t = msType(static_cast<TypeNode *>(n));
      if (t.cls == CType::Void)
        continue; // (void)
      // By-value classes are passed in a register (1, 2, 4, 8 bytes) or
      // by reference: an integer register either way.
      if (t.cls == CType::Record)
        t.cls = CType::Int;
      p.params.push_back({"", t});
    }
  return p;
}

/// Splits the demangled parameter list "(int, double, QString const&)" at
/// top-level commas.
std::vector<std::string> splitParams(llvm::StringRef list) {
  std::vector<std::string> out;
  int depth = 0;
  size_t start = 0;
  for (size_t i = 0; i < list.size(); ++i) {
    char c = list[i];
    if (c == '(' || c == '<' || c == '[')
      ++depth;
    else if (c == ')' || c == '>' || c == ']')
      --depth;
    else if (c == ',' && depth == 0) {
      out.push_back(list.slice(start, i).trim().str());
      start = i + 1;
    }
  }
  if (!list.trim().empty())
    out.push_back(list.substr(start).trim().str());
  return out;
}

std::optional<Prototype> fromItanium(llvm::StringRef name) {
  llvm::ItaniumPartialDemangler d;
  std::string owned = name.str();
  if (d.partialDemangle(owned.c_str()) || !d.isFunction())
    return std::nullopt;
  Prototype p;
  p.source = "itanium mangling";
  size_t n = 0;
  if (char *fname = d.getFunctionName(nullptr, &n)) {
    p.name = fname;
    std::free(fname);
  }
  std::string params;
  if (char *ps = d.getFunctionParameters(nullptr, &n)) {
    params = ps;
    std::free(ps);
  }
  llvm::StringRef list = llvm::StringRef(params).trim();
  if (list.consume_front("(") && list.consume_back(")")) {
    for (const std::string &s : splitParams(list)) {
      if (s == "void")
        continue;
      if (s == "...") {
        p.variadic = true;
        continue;
      }
      CType t;
      t.spelling = s;
      bool fp = s == "float" || s == "double" || s == "long double";
      t.cls = fp ? CType::FP : CType::Int;
      t.size = s == "float" ? 4 : 8;
      p.params.push_back({"", t});
    }
  }
  if (char *rt = d.getFunctionReturnType(nullptr, &n)) {
    p.ret.spelling = rt;
    std::free(rt);
  }
  llvm::StringRef ret = p.ret.spelling;
  p.retUnknown = ret.empty();
  p.ret.cls = ret.empty() || ret == "void" ? CType::Void
              : ret == "float" || ret == "double" ? CType::FP
                                                  : CType::Int;
  // A function in a class scope that is not a constructor/destructor
  // could be static; assume a member (one argument too many at worst).
  if (char *ctx = d.getFunctionDeclContextName(nullptr, &n)) {
    if (*ctx) {
      p.hasThis = true;
      p.params.insert(p.params.begin(),
                      {"this", CType{std::string(ctx) + " *", CType::Int, 8, true}});
    }
    std::free(ctx);
  }
  return p;
}

} // namespace

std::optional<Prototype>
service::prototypeFromMangledName(llvm::StringRef name) {
  if (name.starts_with("?"))
    return fromMicrosoft(name);
  if (name.starts_with("_Z"))
    return fromItanium(name);
  return std::nullopt;
}
