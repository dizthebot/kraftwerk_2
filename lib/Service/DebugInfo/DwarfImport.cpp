//===- DwarfImport.cpp - DWARF -> DebugImport ------------------------------===//
//
// docs/debuginfo-design.md, "Importing (DWARF)": DWARFContext over the binary
// or its debug file. Functions are DW_TAG_subprogram definitions with a
// low_pc / high_pc (inlined copies are not functions), named by their
// linkage name (mangled C++) or name, following DW_AT_specification and
// DW_AT_abstract_origin; globals are DW_TAG_variable with a DW_OP_addr (or
// DW_OP_addrx) location. Stack variables (phase 4) are DW_TAG_variable
// children with a single DW_OP_fbreg / DW_OP_bregN location, placed relative
// to the entry stack pointer through the CFI rows of their function.
//
//===----------------------------------------------------------------------===//

#include "kraftwerk/Service/DebugInfo.h"
#include "TypeSink.h"
#include "kraftwerk/Service/TypeLibrary.h"
#include "kraftwerk/Support/BinaryImage.h"

#include "llvm/BinaryFormat/Dwarf.h"
#include "llvm/DebugInfo/DWARF/DWARFContext.h"
#include "llvm/DebugInfo/DWARF/DWARFDebugFrame.h"
#include "llvm/DebugInfo/DWARF/DWARFDie.h"
#include "llvm/DebugInfo/DWARF/DWARFLocationExpression.h"
#include "llvm/DebugInfo/DWARF/DWARFUnit.h"
#include "llvm/ADT/StringExtras.h"
#include "llvm/Object/MachOUniversal.h"
#include "llvm/Object/ObjectFile.h"
#include "llvm/Support/Endian.h"
#include "llvm/Support/LEB128.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/MemoryBuffer.h"
#include "llvm/Support/Path.h"

#include <set>

using namespace llvm;
using namespace kraftwerk;
using namespace kraftwerk::service;
namespace json = llvm::json;

namespace {

/// The object to read: the file itself, or the slice of a universal
/// (dSYM) file for the image's architecture.
Expected<std::unique_ptr<object::ObjectFile>> openObject(MemoryBufferRef ref,
                                                         const BinaryImage &image) {
  if (identify_magic(ref.getBuffer()) != file_magic::macho_universal_binary)
    return object::ObjectFile::createObjectFile(ref);
  auto fat = object::MachOUniversalBinary::create(ref);
  if (!fat)
    return fat.takeError();
  StringRef want = image.arch() == BinaryImage::Arch::AArch64 ? "arm64"
                   : image.arch() == BinaryImage::Arch::X86_64 ? "x86_64"
                                                                : "";
  std::unique_ptr<object::ObjectFile> first;
  for (const auto &o : (*fat)->objects()) {
    auto mo = o.getAsObjectFile();
    if (!mo) {
      consumeError(mo.takeError());
      continue;
    }
    if (StringRef(o.getArchFlagName()).starts_with(want) && !want.empty())
      return std::unique_ptr<object::ObjectFile>(std::move(*mo));
    if (!first)
      first = std::move(*mo);
  }
  if (!first)
    return createStringError("no readable slice");
  return std::move(first);
}

const char *nameOf(DWARFDie d) {
  if (const char *n = d.getLinkageName())
    return n;
  return d.getShortName();
}

/// The address of a global's single-location expression, if it is one.
/// A function's entry and extent: DW_AT_low_pc / high_pc, else its first
/// DW_AT_ranges entry (clang's split DWARF, and functions in pieces).
bool entryRange(DWARFDie d, uint64_t &lo, uint64_t &hi) {
  uint64_t sec = 0;
  if (d.getLowAndHighPC(lo, hi, sec))
    return hi > lo;
  if (!d.find(dwarf::DW_AT_ranges))
    return false;
  auto ranges = d.getAddressRanges();
  if (!ranges) {
    consumeError(ranges.takeError());
    return false;
  }
  for (const DWARFAddressRange &r : *ranges)
    if (r.HighPC > r.LowPC) {
      lo = r.LowPC;
      hi = r.HighPC;
      return true;
    }
  return false;
}

std::optional<uint64_t> globalAddress(DWARFDie d) {
  auto loc = d.find(dwarf::DW_AT_location);
  if (!loc)
    return std::nullopt;
  auto block = loc->getAsBlock();
  if (!block || block->empty())
    return std::nullopt;
  DWARFUnit *cu = d.getDwarfUnit();
  uint8_t asize = cu->getAddressByteSize();
  ArrayRef<uint8_t> b = *block;
  if (b[0] == dwarf::DW_OP_addr && b.size() == 1u + asize) {
    bool le = cu->getContext().isLittleEndian();
    if (asize == 8)
      return le ? support::endian::read64le(b.data() + 1) : support::endian::read64be(b.data() + 1);
    if (asize == 4)
      return le ? support::endian::read32le(b.data() + 1) : support::endian::read32be(b.data() + 1);
    return std::nullopt;
  }
  if (b[0] == dwarf::DW_OP_addrx || b[0] == dwarf::DW_OP_GNU_addr_index) {
    unsigned n = 0;
    uint64_t idx = decodeULEB128(b.data() + 1, &n, b.data() + b.size());
    if (1 + n != b.size())
      return std::nullopt;
    if (auto sa = cu->getAddrOffsetSectionItem(uint32_t(idx)))
      return sa->Address;
  }
  return std::nullopt;
}

/// Where registers stand in a function's body relative to the entry stack
/// pointer, from the CFI (.eh_frame / .debug_frame of the debug file or
/// the binary). On entry the CFA is SP + `retBias` (the return address
/// pushed on x86); a body row "CFA = R + k" puts R at entry + retBias - k.
/// The largest k per register is the body's (the prolog grows it, the
/// epilog shrinks it again).
struct Frames {
  std::vector<const DWARFDebugFrame *> tables;
  int64_t retBias = 0;
  std::map<uint64_t, std::map<uint32_t, int64_t>> cache;

  // FDEs of all tables by start address, built on first use (where the
  // debug file and the binary both describe a function, either will do).
  std::vector<std::pair<uint64_t, const dwarf::FDE *>> index;
  bool indexed = false;
  const dwarf::FDE *fdeFor(uint64_t func) {
    if (!indexed) {
      indexed = true;
      for (const DWARFDebugFrame *t : tables)
        for (const dwarf::FrameEntry &e : t->entries())
          if (auto *fde = dyn_cast<dwarf::FDE>(&e); fde && fde->getAddressRange())
            index.push_back({fde->getInitialLocation(), fde});
      std::stable_sort(index.begin(), index.end(),
                       [](const auto &a, const auto &b) { return a.first < b.first; });
    }
    auto it = std::upper_bound(index.begin(), index.end(), func,
                               [](uint64_t v, const auto &e) { return v < e.first; });
    // The candidates start at or before func; the nearest covering one.
    while (it != index.begin()) {
      --it;
      const dwarf::FDE *f = it->second;
      if (func < f->getInitialLocation() + f->getAddressRange())
        return f;
      if (it->first + (1u << 20) < func)
        break; // no FDE spans that far
    }
    return nullptr;
  }

  const std::map<uint32_t, int64_t> *at(uint64_t func) {
    auto [it, fresh] = cache.try_emplace(func);
    if (!fresh)
      return it->second.empty() ? nullptr : &it->second;
    const dwarf::FDE *fde = fdeFor(func);
    if (!fde)
      return nullptr;
    auto table = dwarf::createUnwindTable(fde);
    if (!table) {
      consumeError(table.takeError());
      return nullptr;
    }
    for (const dwarf::UnwindRow &r : *table) {
      const dwarf::UnwindLocation &cfa = r.getCFAValue();
      if (cfa.getLocation() != dwarf::UnwindLocation::RegPlusOffset || cfa.getDereference())
        continue;
      auto [k, added] = it->second.try_emplace(cfa.getRegister(), cfa.getOffset());
      if (!added)
        k->second = std::max<int64_t>(k->second, cfa.getOffset());
    }
    return it->second.empty() ? nullptr : &it->second;
  }
  /// Register `reg`'s body value minus the entry SP.
  std::optional<int64_t> regOffset(uint64_t func, uint32_t reg) {
    const auto *m = at(func);
    if (!m)
      return std::nullopt;
    auto it = m->find(reg);
    if (it == m->end())
      return std::nullopt;
    return retBias - it->second;
  }
};

/// A location or frame base expression of one operation: the CFA, or a
/// register plus an offset (DW_OP_regN as a frame base is that register).
struct Base {
  bool cfa = false;
  uint32_t reg = 0;
  int64_t off = 0;
};
/// The register of a location that is one register (DW_OP_regN,
/// DW_OP_regx).
std::optional<uint32_t> registerOf(ArrayRef<uint8_t> b) {
  if (b.size() == 1 && b[0] >= dwarf::DW_OP_reg0 && b[0] <= dwarf::DW_OP_reg31)
    return b[0] - dwarf::DW_OP_reg0;
  if (!b.empty() && b[0] == dwarf::DW_OP_regx) {
    unsigned n = 0;
    uint64_t r = decodeULEB128(b.data() + 1, &n, b.data() + b.size());
    if (1 + n == b.size())
      return uint32_t(r);
  }
  return std::nullopt;
}

/// A DWARF register number's name; 32-bit names for values of 4 bytes or
/// less in 64-bit general registers.
std::string dwarfRegName(BinaryImage::Arch arch, uint32_t r, uint64_t size) {
  bool narrow = size && size <= 4;
  switch (arch) {
  case BinaryImage::Arch::X86_64: {
    static const char *q[] = {"rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp"};
    static const char *d[] = {"eax", "edx", "ecx", "ebx", "esi", "edi", "ebp", "esp"};
    if (r < 8)
      return narrow ? d[r] : q[r];
    if (r < 16)
      return "r" + std::to_string(r) + (narrow ? "d" : "");
    if (r >= 17 && r <= 32)
      return "xmm" + std::to_string(r - 17);
    break;
  }
  case BinaryImage::Arch::X86_32: {
    static const char *d[] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
    if (r < 8)
      return d[r];
    if (r >= 21 && r <= 28)
      return "xmm" + std::to_string(r - 21);
    break;
  }
  case BinaryImage::Arch::AArch64:
    if (r <= 30)
      return (narrow ? "w" : "x") + std::to_string(r);
    if (r == 31)
      return "sp";
    if (r >= 64 && r <= 95)
      return "v" + std::to_string(r - 64);
    break;
  case BinaryImage::Arch::ARM:
    if (r <= 15)
      return "r" + std::to_string(r);
    break;
  default:
    break;
  }
  return "reg" + std::to_string(r);
}

std::optional<Base> singleBase(ArrayRef<uint8_t> b, bool isFrameBase) {
  if (b.empty())
    return std::nullopt;
  const uint8_t *p = b.data() + 1, *end = b.data() + b.size();
  unsigned n = 0;
  uint8_t op = b[0];
  Base r;
  if (isFrameBase && op == dwarf::DW_OP_call_frame_cfa && b.size() == 1) {
    r.cfa = true;
    return r;
  }
  if (isFrameBase && op >= dwarf::DW_OP_reg0 && op <= dwarf::DW_OP_reg31 && b.size() == 1) {
    r.reg = op - dwarf::DW_OP_reg0;
    return r;
  }
  if (isFrameBase && op == dwarf::DW_OP_regx) {
    r.reg = uint32_t(decodeULEB128(p, &n, end));
    return p + n == end ? std::optional<Base>(r) : std::nullopt;
  }
  if (op >= dwarf::DW_OP_breg0 && op <= dwarf::DW_OP_breg31) {
    r.reg = op - dwarf::DW_OP_breg0;
  } else if (op == dwarf::DW_OP_bregx) {
    r.reg = uint32_t(decodeULEB128(p, &n, end));
    p += n;
  } else if (op == dwarf::DW_OP_fbreg && !isFrameBase) {
    r.cfa = true; // marks "the frame base"; resolved by the caller
    r.reg = ~0u;
  } else {
    return std::nullopt;
  }
  r.off = decodeSLEB128(p, &n, end);
  return p + n == end ? std::optional<Base>(r) : std::nullopt;
}

/// DWARF types as type library expressions (docs/debuginfo-design.md,
/// "Types").
struct DwarfTypes {
  DWARFContext &ctx;
  dbg::TypeSink &sink;
  uint64_t ptrSize;
  std::map<uint64_t, json::Value> cache; // DIE offset -> expression
  std::map<uint64_t, uint64_t> aligns;
  bool indexed = false;
  std::map<std::pair<std::string, std::string>, DWARFDie> defs; // (kw, name)
  /// The units with their DIEs: a split unit's .dwo unit instead of its
  /// skeleton.
  std::vector<DWARFUnit *> units = {};

  static std::string kwOf(dwarf::Tag t) {
    return t == dwarf::DW_TAG_union_type ? "union"
           : t == dwarf::DW_TAG_enumeration_type ? "enum"
                                                 : "struct";
  }

  /// "ns::Outer::Inner" for C++, the plain name for C.
  std::string qualified(DWARFDie d) {
    const char *n = d.getShortName();
    if (!n)
      return "";
    std::string out = n;
    for (DWARFDie p = d.getParent(); p; p = p.getParent()) {
      dwarf::Tag t = p.getTag();
      if (t == dwarf::DW_TAG_namespace || t == dwarf::DW_TAG_structure_type ||
          t == dwarf::DW_TAG_class_type || t == dwarf::DW_TAG_union_type) {
        const char *pn = p.getShortName();
        out = std::string(pn ? pn : "(anonymous namespace)") + "::" + out;
      } else if (t == dwarf::DW_TAG_compile_unit || t == dwarf::DW_TAG_partial_unit) {
        break;
      } else {
        break; // local types: their own name
      }
    }
    return out;
  }

  /// A declaration ("struct foo;") resolved to its definition by name.
  DWARFDie definition(DWARFDie d) {
    if (!d.find(dwarf::DW_AT_declaration))
      return d;
    if (!indexed) {
      indexed = true;
      for (DWARFUnit *u : units)
        for (const DWARFDebugInfoEntry &e : u->dies()) {
          DWARFDie x(u, &e);
          dwarf::Tag t = x.getTag();
          if ((t == dwarf::DW_TAG_structure_type || t == dwarf::DW_TAG_class_type ||
               t == dwarf::DW_TAG_union_type || t == dwarf::DW_TAG_enumeration_type) &&
              !x.find(dwarf::DW_AT_declaration) && x.getShortName())
            defs.emplace(std::make_pair(kwOf(t), qualified(x)), x);
        }
    }
    auto it = defs.find({kwOf(d.getTag()), qualified(d)});
    return it == defs.end() ? d : it->second;
  }

  json::Value typeOf(DWARFDie d) {
    return type(d.getAttributeValueAsReferencedDie(dwarf::DW_AT_type));
  }

  uint64_t sizeOf(DWARFDie d) {
    return dwarf::toUnsigned(d.find(dwarf::DW_AT_byte_size), 0);
  }

  uint64_t alignOf(DWARFDie t) {
    for (unsigned i = 0; t && i < 32; ++i) {
      dwarf::Tag tag = t.getTag();
      if (tag == dwarf::DW_TAG_typedef || tag == dwarf::DW_TAG_const_type ||
          tag == dwarf::DW_TAG_volatile_type || tag == dwarf::DW_TAG_restrict_type ||
          tag == dwarf::DW_TAG_atomic_type || tag == dwarf::DW_TAG_array_type)
        t = t.getAttributeValueAsReferencedDie(dwarf::DW_AT_type);
      else
        break;
    }
    if (!t)
      return 1;
    if (auto a = dwarf::toUnsigned(t.find(dwarf::DW_AT_alignment)))
      return *a;
    switch (t.getTag()) {
    case dwarf::DW_TAG_pointer_type:
    case dwarf::DW_TAG_reference_type:
    case dwarf::DW_TAG_rvalue_reference_type:
      return ptrSize;
    case dwarf::DW_TAG_base_type:
    case dwarf::DW_TAG_enumeration_type:
      return std::max<uint64_t>(1, std::min<uint64_t>(sizeOf(t), 16));
    case dwarf::DW_TAG_structure_type:
    case dwarf::DW_TAG_class_type:
    case dwarf::DW_TAG_union_type: {
      t = definition(t);
      if (auto it = aligns.find(t.getOffset()); it != aligns.end())
        return it->second;
      aligns[t.getOffset()] = 1; // recursion
      uint64_t a = 1;
      for (DWARFDie c : t.children())
        if ((c.getTag() == dwarf::DW_TAG_member || c.getTag() == dwarf::DW_TAG_inheritance) &&
            !c.find(dwarf::DW_AT_declaration))
          a = std::max(a, alignOf(c.getAttributeValueAsReferencedDie(dwarf::DW_AT_type)));
      return aligns[t.getOffset()] = a;
    }
    default:
      return 1;
    }
  }

  json::Value type(DWARFDie d) {
    if (!d)
      return json::Value("void");
    if (auto it = cache.find(d.getOffset()); it != cache.end())
      return it->second;
    json::Value v = compute(d);
    cache.insert({d.getOffset(), v});
    return v;
  }

  json::Value compute(DWARFDie d) {
    switch (d.getTag()) {
    case dwarf::DW_TAG_base_type: {
      uint64_t enc = dwarf::toUnsigned(d.find(dwarf::DW_AT_encoding), 0);
      uint64_t size = sizeOf(d);
      StringRef name = d.getShortName() ? d.getShortName() : "";
      using C = dbg::TypeSink::Class;
      switch (enc) {
      case dwarf::DW_ATE_boolean:
        return sink.builtin(C::Bool, false, size, name == "bool" ? "_Bool" : name);
      case dwarf::DW_ATE_float:
        return sink.builtin(C::FP, true, size, name);
      case dwarf::DW_ATE_signed_char:
      case dwarf::DW_ATE_unsigned_char:
        if (name == "char")
          return sink.builtin(C::Char, true, size, name);
        return sink.builtin(C::Int, enc == dwarf::DW_ATE_signed_char, size, name);
      case dwarf::DW_ATE_signed:
        return sink.builtin(C::Int, true, size, name);
      default:
        return sink.builtin(C::Int, false, size, name);
      }
    }
    case dwarf::DW_TAG_pointer_type:
    case dwarf::DW_TAG_reference_type:
    case dwarf::DW_TAG_rvalue_reference_type:
      return json::Object{{"ptr", typeOf(d)}};
    case dwarf::DW_TAG_ptr_to_member_type:
      return json::Object{{"ptr", json::Value("void")}};
    case dwarf::DW_TAG_const_type:
      return json::Object{{"const", typeOf(d)}};
    case dwarf::DW_TAG_volatile_type:
    case dwarf::DW_TAG_restrict_type:
    case dwarf::DW_TAG_atomic_type:
      return typeOf(d);
    case dwarf::DW_TAG_typedef: {
      std::string name = qualified(d);
      if (name.empty())
        return typeOf(d);
      if (sink.claimedOrPlatform(name))
        return json::Value(name);
      if (!sink.wants(name))
        return typeOf(d);
      sink.claim(name);
      cache.insert({d.getOffset(), json::Value(name)});
      sink.defineType(name, json::Object{{"typedef", typeOf(d)}});
      return json::Value(name);
    }
    case dwarf::DW_TAG_structure_type:
    case dwarf::DW_TAG_class_type:
    case dwarf::DW_TAG_union_type:
    case dwarf::DW_TAG_enumeration_type:
      return named(d);
    case dwarf::DW_TAG_array_type: {
      json::Value t = typeOf(d);
      std::vector<std::optional<uint64_t>> dims;
      for (DWARFDie c : d.children()) {
        if (c.getTag() != dwarf::DW_TAG_subrange_type)
          continue;
        if (auto n = dwarf::toUnsigned(c.find(dwarf::DW_AT_count)))
          dims.push_back(*n);
        else if (auto u = c.find(dwarf::DW_AT_upper_bound); u && u->getAsUnsignedConstant())
          dims.push_back(*u->getAsUnsignedConstant() + 1);
        else
          dims.push_back(std::nullopt);
      }
      if (dims.empty())
        dims.push_back(std::nullopt);
      for (size_t i = dims.size(); i-- > 0;) {
        json::Object a{{"array", std::move(t)}};
        if (dims[i])
          a["n"] = int64_t(*dims[i]);
        t = std::move(a);
      }
      return t;
    }
    case dwarf::DW_TAG_subroutine_type: {
      json::Array params;
      bool variadic = false;
      for (DWARFDie c : d.children()) {
        if (c.getTag() == dwarf::DW_TAG_formal_parameter)
          params.push_back(typeOf(c));
        else if (c.getTag() == dwarf::DW_TAG_unspecified_parameters)
          variadic = true;
      }
      return json::Object{{"fn", json::Object{{"ret", typeOf(d)},
                                              {"params", std::move(params)},
                                              {"variadic", variadic}}}};
    }
    default:
      return json::Value("void");
    }
  }

  /// Records and enums: by name ("struct config", "enum state"), defined
  /// once; untagged ones inline.
  json::Value named(DWARFDie d) {
    std::string kw = kwOf(d.getTag());
    DWARFDie def = definition(d);
    std::string qn = qualified(def);
    if (qn.empty())
      return body(def, kw);
    std::string name = kw + " " + qn;
    if (sink.claimedOrPlatform(name))
      return json::Value(name);
    if (!sink.wants(name))
      return json::Value("void");
    cache.insert({d.getOffset(), json::Value(name)});
    cache.insert({def.getOffset(), json::Value(name)});
    sink.claim(name);
    if (def.find(dwarf::DW_AT_declaration))
      sink.defineType(name, json::Object{{"opaque", kw == "enum" ? "enum" : kw}});
    else
      sink.defineType(name, body(def, kw));
    return json::Value(name);
  }

  json::Value body(DWARFDie d, const std::string &kw) {
    if (kw == "enum") {
      json::Array values;
      for (DWARFDie c : d.children()) {
        if (c.getTag() != dwarf::DW_TAG_enumerator || !c.getShortName())
          continue;
        auto v = c.find(dwarf::DW_AT_const_value);
        if (!v)
          continue;
        int64_t value = v->getAsSignedConstant().value_or(int64_t(v->getAsUnsignedConstant().value_or(0)));
        if (v->getForm() == dwarf::DW_FORM_udata)
          value = int64_t(v->getAsUnsignedConstant().value_or(0));
        values.push_back(json::Array{c.getShortName(), value});
      }
      uint64_t size = sizeOf(d);
      return json::Object{{"enum", json::Object{{"size", int64_t(size ? size : 4)},
                                                {"values", std::move(values)}}}};
    }
    json::Array fields;
    for (DWARFDie c : d.children()) {
      dwarf::Tag t = c.getTag();
      if ((t != dwarf::DW_TAG_member && t != dwarf::DW_TAG_inheritance) ||
          c.find(dwarf::DW_AT_declaration) || c.find(dwarf::DW_AT_external))
        continue;
      uint64_t byteOff = 0;
      if (auto loc = c.find(dwarf::DW_AT_data_member_location)) {
        if (auto k = loc->getAsUnsignedConstant())
          byteOff = *k;
        else if (auto b = loc->getAsBlock(); b && !b->empty() && (*b)[0] == dwarf::DW_OP_plus_uconst) {
          unsigned n = 0;
          byteOff = decodeULEB128(b->data() + 1, &n, b->data() + b->size());
        }
      }
      uint64_t bitOff = byteOff * 8;
      std::optional<uint64_t> width = dwarf::toUnsigned(c.find(dwarf::DW_AT_bit_size));
      if (width) {
        if (auto dbo = dwarf::toUnsigned(c.find(dwarf::DW_AT_data_bit_offset)))
          bitOff = *dbo;
        else if (auto bo = dwarf::toUnsigned(c.find(dwarf::DW_AT_bit_offset))) {
          // DWARF 2-3: from the most significant bit of the storage unit.
          uint64_t unit = sizeOf(c);
          if (!unit)
            unit = sizeOf(c.getAttributeValueAsReferencedDie(dwarf::DW_AT_type));
          bitOff = byteOff * 8 + unit * 8 - *bo - *width;
        }
      }
      std::string fname;
      json::Value ft = typeOf(c);
      if (t == dwarf::DW_TAG_inheritance) {
        DWARFDie base = c.getAttributeValueAsReferencedDie(dwarf::DW_AT_type);
        fname = base ? qualified(definition(base)) : "base";
        for (char &ch : fname)
          if (ch == ':')
            ch = '_';
      } else if (const char *n = c.getShortName()) {
        fname = n;
      }
      json::Array f{fname, std::move(ft), int64_t(bitOff)};
      if (width)
        f.push_back(int64_t(*width));
      fields.push_back(std::move(f));
    }
    json::Object rec{{"size", int64_t(sizeOf(d))},
                     {"align", int64_t(alignOf(d))},
                     {"fields", std::move(fields)}};
    return json::Object{{kw, std::move(rec)}};
  }

  /// A subprogram's prototype as a library function entry.
  json::Object prototype(DWARFDie d, StringRef name) {
    DWARFDie origin = d.getAttributeValueAsReferencedDie(dwarf::DW_AT_abstract_origin);
    if (!origin)
      origin = d.getAttributeValueAsReferencedDie(dwarf::DW_AT_specification);
    if (origin) {
      if (DWARFDie o2 = origin.getAttributeValueAsReferencedDie(dwarf::DW_AT_specification))
        origin = o2;
    }
    auto hasParams = [](DWARFDie x) {
      for (DWARFDie c : x.children())
        if (c.getTag() == dwarf::DW_TAG_formal_parameter || c.getTag() == dwarf::DW_TAG_unspecified_parameters)
          return true;
      return false;
    };
    DWARFDie src = hasParams(d) || !origin ? d : origin;
    json::Array params;
    bool variadic = false;
    for (DWARFDie c : src.children()) {
      if (c.getTag() == dwarf::DW_TAG_unspecified_parameters) {
        variadic = true;
        continue;
      }
      if (c.getTag() != dwarf::DW_TAG_formal_parameter)
        continue;
      DWARFDie pt;
      if (auto f = c.findRecursively(dwarf::DW_AT_type))
        pt = c.getAttributeValueAsReferencedDie(*f);
      const char *pn = c.getShortName();
      params.push_back(json::Object{{"name", pn ? pn : ""}, {"type", type(pt)}});
    }
    DWARFDie rt;
    if (auto f = d.findRecursively(dwarf::DW_AT_type))
      rt = d.getAttributeValueAsReferencedDie(*f);
    return json::Object{{"name", name},
                        {"params", std::move(params)},
                        {"ret", type(rt)},
                        {"variadic", variadic}};
  }
};

} // namespace

std::optional<DebugImport> dbg::importDwarf(StringRef path, const BinaryImage &image,
                                               const TypeLibrary *platform, std::string &error,
                                               StringRef binaryPath, DebugProgress *progress) {
  auto buf = MemoryBuffer::getFile(path, /*IsText=*/false, /*RequiresNullTerminator=*/false);
  if (!buf) {
    error = "cannot read " + path.str();
    return std::nullopt;
  }
  auto obj = openObject((*buf)->getMemBufferRef(), image);
  if (!obj) {
    error = "not an object file: " + toString(obj.takeError());
    return std::nullopt;
  }
  if ((*obj)->isRelocatableObject()) {
    error = "a relocatable object: its DWARF addresses are section offsets, not the image's";
    return std::nullopt;
  }
  // Split DWARF: a .dwp beside the debug file or the binary.
  std::string dwp;
  std::vector<std::string> dwpPlaces;
  for (StringRef base : {path, binaryPath})
    if (!base.empty()) {
      dwpPlaces.push_back(base.str() + ".dwp");
      if (dwp.empty() && sys::fs::exists(dwpPlaces.back()))
        dwp = dwpPlaces.back();
    }
  std::unique_ptr<DWARFContext> ctx = DWARFContext::create(
      **obj, DWARFContext::ProcessDebugRelocations::Process, nullptr, dwp,
      [](Error e) { consumeError(std::move(e)); }, [](Error e) { consumeError(std::move(e)); });
  DebugImport imp;
  imp.kind = "dwarf";
  imp.source = "DWARF: " + path.str();
  uint64_t ptrSize = image.pointerBytes();
  dbg::TypeSink sink(platform, imp);
  DwarfTypes types{*ctx, sink, ptrSize, {}, {}, false, {}};
  // Each unit with its DIEs. A skeleton unit (DWARF 5 split, or the GNU
  // extension) points at its .dwo: in the .dwp, at DW_AT_comp_dir +
  // DW_AT_dwo_name, or by its file name beside the binary; LLVM checks
  // the DWO id.
  unsigned split = 0;
  std::vector<std::string> missingDwo;
  std::set<std::string> looked; // .dwo/.dwp places, for the cache
  for (const auto &cu : ctx->compile_units()) {
    DWARFDie top = cu->getUnitDIE();
    const char *dwoName = top ? dwarf::toString(top.find({dwarf::DW_AT_dwo_name, dwarf::DW_AT_GNU_dwo_name}), nullptr)
                              : nullptr;
    if (!dwoName) {
      types.units.push_back(cu.get());
      continue;
    }
    ++split;
    SmallString<256> alt(sys::path::parent_path(binaryPath.empty() ? path : binaryPath));
    sys::path::append(alt, sys::path::filename(dwoName));
    SmallString<256> named;
    if (sys::path::is_relative(dwoName))
      if (const char *dir = dwarf::toString(top.find(dwarf::DW_AT_comp_dir), nullptr))
        named = dir;
    sys::path::append(named, dwoName);
    looked.insert(std::string(named));
    looked.insert(std::string(alt));
    DWARFDie full = cu->getNonSkeletonUnitDIE(/*ExtractUnitDIEOnly=*/false, alt);
    if (full && full.getDwarfUnit()->isDWOUnit()) {
      types.units.push_back(full.getDwarfUnit());
    } else {
      missingDwo.push_back(dwoName);
      types.units.push_back(cu.get());
    }
  }
  if (split)
    looked.insert(dwpPlaces.begin(), dwpPlaces.end());
  for (const std::string &p : looked)
    imp.inputs.push_back({p, fileStamp(p)});
  if (!dwp.empty())
    imp.source += " + " + dwp;
  else if (split > missingDwo.size())
    imp.source += " + " + std::to_string(split - missingDwo.size()) + " .dwo";
  if (!missingDwo.empty()) {
    std::string names;
    for (size_t i = 0; i < missingDwo.size() && i < 3; ++i)
      names += (i ? ", " : "") + missingDwo[i];
    imp.warnings.push_back(std::to_string(missingDwo.size()) + " of " + std::to_string(split) +
                           " split units not found (" + names +
                           (missingDwo.size() > 3 ? ", ..." : "") +
                           "): put the .dwo files or the .dwp beside the binary");
  }
  // CFI for stack variables: the debug file's, then the binary's (a split
  // debug file keeps .eh_frame as NOBITS).
  Frames frames;
  if (image.arch() == BinaryImage::Arch::X86_64)
    frames.retBias = 8;
  else if (image.arch() == BinaryImage::Arch::X86_32)
    frames.retBias = 4;
  std::unique_ptr<MemoryBuffer> binBuf;
  std::unique_ptr<object::ObjectFile> binObj;
  std::unique_ptr<DWARFContext> binCtx;
  auto addFrames = [&](DWARFContext &c) {
    for (bool eh : {false, true}) {
      auto t = eh ? c.getEHFrame() : c.getDebugFrame();
      if (!t)
        consumeError(t.takeError());
      else if (*t && !(*t)->entries().empty())
        frames.tables.push_back(*t);
    }
  };
  addFrames(*ctx);
  if (!binaryPath.empty() && binaryPath != path)
    if (auto bb = MemoryBuffer::getFile(binaryPath, false, false)) {
      binBuf = std::move(*bb);
      if (auto bo = openObject(binBuf->getMemBufferRef(), image)) {
        binObj = std::move(*bo);
        binCtx = DWARFContext::create(*binObj, DWARFContext::ProcessDebugRelocations::Process, nullptr, "",
                                      [](Error e) { consumeError(std::move(e)); },
                                      [](Error e) { consumeError(std::move(e)); });
        addFrames(*binCtx);
      } else {
        consumeError(bo.takeError());
      }
    }
  unsigned unplaced = 0;
  // A function's stack variables (not those of inlined copies), and the
  // register ranges of its variables and of inlined code's.
  auto stackVars = [&](DWARFDie fn, uint64_t lo) {
    std::optional<Base> fb;
    if (auto a = fn.find(dwarf::DW_AT_frame_base))
      if (auto blk = a->getAsBlock())
        fb = singleBase(*blk, true);
    std::vector<std::pair<DWARFDie, bool>> work{{fn, false}}; // (scope, inlined)
    while (!work.empty()) {
      auto [d, inlined] = work.back();
      work.pop_back();
      for (DWARFDie c : d.children()) {
        dwarf::Tag t = c.getTag();
        if (t == dwarf::DW_TAG_lexical_block || t == dwarf::DW_TAG_inlined_subroutine) {
          work.push_back({c, inlined || t == dwarf::DW_TAG_inlined_subroutine});
          continue;
        }
        bool param = t == dwarf::DW_TAG_formal_parameter;
        if (t != dwarf::DW_TAG_variable && !param)
          continue;
        if (!c.find(dwarf::DW_AT_location))
          continue;
        auto locs = c.getLocations(dwarf::DW_AT_location);
        if (!locs) {
          consumeError(locs.takeError());
          continue;
        }
        const char *vn = c.getShortName();
        uint64_t vsize = 0;
        if (auto f = c.findRecursively(dwarf::DW_AT_type))
          if (DWARFDie ty = c.getAttributeValueAsReferencedDie(*f))
            vsize = ty.getTypeSize(ptrSize).value_or(0);
        // Register ranges (optimized code), and the stack home: the same
        // memory location in every entry, and never a register (as for
        // PDB S_LOCAL ranges).
        std::optional<Base> loc;
        bool conflict = false;
        for (const DWARFLocationExpression &l : *locs) {
          ArrayRef<uint8_t> e(l.Expr);
          if (auto reg = registerOf(e)) {
            conflict = true;
            if (!vn)
              continue;
            std::string where = dwarfRegName(image.arch(), *reg, vsize);
            if (l.Range) {
              imp.varLocs.push_back({l.Range->LowPC, l.Range->HighPC, vn, where});
            } else if (auto scope = d.getAddressRanges()) {
              for (const DWARFAddressRange &r : *scope)
                imp.varLocs.push_back({r.LowPC, r.HighPC, vn, where});
            } else {
              consumeError(scope.takeError());
            }
            continue;
          }
          auto b = singleBase(e, false);
          if (!b)
            continue; // a constant, an entry value: not a home
          if (!loc)
            loc = b;
          else if (loc->reg != b->reg || loc->off != b->off)
            conflict = true;
        }
        if (param || inlined || !loc || conflict)
          continue; // parameters are named by the prototype
        std::optional<int64_t> at;
        if (loc->reg == ~0u) { // DW_OP_fbreg
          if (fb && fb->cfa)
            at = frames.retBias + loc->off;
          else if (fb)
            if (auto r = frames.regOffset(lo, fb->reg))
              at = *r + fb->off + loc->off;
        } else if (auto r = frames.regOffset(lo, loc->reg)) {
          at = *r + loc->off;
        }
        const char *n = c.getShortName();
        DWARFDie vt;
        if (auto f = c.findRecursively(dwarf::DW_AT_type))
          vt = c.getAttributeValueAsReferencedDie(*f);
        if (!at || !n || !vt) {
          unplaced += !at;
          continue;
        }
        std::string off = *at < 0 ? "-" + utohexstr(uint64_t(-*at), true) : utohexstr(uint64_t(*at), true);
        sink.addApplied("local:" + utohexstr(lo, true) + ":" + off,
                        json::Object{{"type", types.type(vt)}, {"var", n}});
      }
    }
  };
  // Units twice: functions and globals, then the remaining named types.
  if (progress)
    progress->setPhase("functions", ctx->getNumCompileUnits());
  for (DWARFUnit *u : types.units) {
    if (progress) {
      if (progress->cancelled()) {
        error = "cancelled";
        return std::nullopt;
      }
      ++progress->done;
    }
    for (const DWARFDebugInfoEntry &e : u->dies()) {
      DWARFDie d(u, &e);
      dwarf::Tag tag = d.getTag();
      if (tag == dwarf::DW_TAG_subprogram) {
        if (d.find(dwarf::DW_AT_declaration))
          continue;
        uint64_t lo = 0, hi = 0;
        if (!entryRange(d, lo, hi))
          continue;
        const char *n = nameOf(d);
        if (!n)
          continue;
        imp.symbols.push_back({lo, hi - lo, n, true});
        // (A thunk that adjusts `this` has no parameters there: its mangled
        // name tells.)
        const StringRef linkage = n;
        const bool thunk = d.find(dwarf::DW_AT_artificial) &&
                           (linkage.starts_with("_ZTh") || linkage.starts_with("_ZTv") ||
                            linkage.starts_with("_ZTc"));
        if (image.isExecutable(lo) && !thunk) {
          const char *shortName = d.getShortName();
          sink.addApplied("func:" + utohexstr(lo, /*LowerCase=*/true),
                          json::Object{{"func", types.prototype(d, shortName ? shortName : n)}});
          stackVars(d, lo);
        }
      } else if (tag == dwarf::DW_TAG_variable) {
        if (d.find(dwarf::DW_AT_declaration))
          continue;
        auto a = globalAddress(d);
        if (!a || !*a)
          continue;
        const char *n = nameOf(d);
        if (!n)
          continue;
        uint64_t size = 0;
        if (DWARFDie t = d.getAttributeValueAsReferencedDie(dwarf::DW_AT_type))
          size = t.getTypeSize(ptrSize).value_or(0);
        imp.symbols.push_back({*a, size, n, false});
        if (DWARFDie t = d.getAttributeValueAsReferencedDie(dwarf::DW_AT_type)) {
          const char *shortName = d.getShortName();
          sink.addApplied("global:" + utohexstr(*a, true),
                          json::Object{{"type", types.type(t)}, {"var", shortName ? shortName : n}});
        }
      }
    }
    if (types.cache.size() > 32768)
      types.cache.clear();
  }
  // Frame tables and separate binary context are no longer needed.
  frames = Frames{};
  binCtx.reset();
  binObj.reset();
  binBuf.reset();
  // Source lines from each unit's line table.
  {
    dbg::FileTable fileIndex{imp, {}};
    for (const auto &cu : ctx->compile_units()) {
      const DWARFDebugLine::LineTable *lt = ctx->getLineTableForUnit(cu.get());
      if (!lt)
        continue;
      std::map<uint64_t, uint32_t> fileOf;
      for (const DWARFDebugLine::Row &row : lt->Rows) {
        uint64_t a = row.Address.Address;
        if (row.EndSequence) {
          imp.lines.push_back({a, 0, 0});
          continue;
        }
        auto it = fileOf.find(row.File);
        if (it == fileOf.end()) {
          std::string name;
          if (!lt->getFileNameByIndex(row.File, cu->getCompilationDir(),
                                      DILineInfoSpecifier::FileLineInfoKind::AbsoluteFilePath,
                                      name))
            name = "?";
          it = fileOf.emplace(row.File, fileIndex(name)).first;
        }
        imp.lines.push_back({a, it->second, row.Line});
      }
    }
  }
  if (imp.symbols.empty())
    imp.warnings.push_back("no functions or globals with addresses in the DWARF");
  if (unplaced)
    imp.warnings.push_back(std::to_string(unplaced) +
                           " stack variables skipped (no frame information for their base register)");
  // Named types nothing above referred to (the Types pane shows them all).
  if (progress)
    progress->setPhase("types", ctx->getNumCompileUnits());
  for (DWARFUnit *u : types.units) {
    if (progress) {
      if (progress->cancelled()) {
        error = "cancelled";
        return std::nullopt;
      }
      ++progress->done;
    }
    for (const DWARFDebugInfoEntry &e : u->dies()) {
      DWARFDie d(u, &e);
      dwarf::Tag t = d.getTag();
      if ((t == dwarf::DW_TAG_structure_type || t == dwarf::DW_TAG_class_type ||
           t == dwarf::DW_TAG_union_type || t == dwarf::DW_TAG_enumeration_type ||
           t == dwarf::DW_TAG_typedef) &&
          d.getShortName() && !d.find(dwarf::DW_AT_declaration))
        types.type(d);
    }
    if (types.cache.size() > 32768)
      types.cache.clear();
  }
  // Release DWARFContext, type caches, and object buffer before building the
  // flat type-library string so they don't overlap in peak memory.
  types.cache.clear();
  types.aligns.clear();
  types.defs.clear();
  types.units.clear();
  ctx.reset();
  (*obj).reset();
  (*buf).reset();
  imp.entries = sink.finish();
  return imp;
}
