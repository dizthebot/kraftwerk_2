//===- Rtti.h - C++ run-time type information ---------------*- C++ -*-===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// Classes, their bases and their virtual function tables from the RTTI a
// C++ compiler leaves in a binary:
//
// MSVC (PE, x64 and x86): the slot before each vftable points to a complete
// object locator {signature, offset, cdOffset, type descriptor, class
// hierarchy descriptor, self (x64)}; the type descriptor holds the
// decorated name (".?AVFoo@ns@@"), the hierarchy descriptor the base class
// array {type descriptor, contained bases, mdisp, pdisp, vdisp, attributes}.
// Found without symbols: the locator's self RVA (x64) or its type
// descriptor's name (x86) checks it. Type descriptors without a vftable
// (thrown types, classes without virtual functions) are listed as well.
//
// Itanium (ELF, Mach-O): _ZTV / _ZTI symbols name the vtables and type info
// objects; bases come from __si_class_type_info / __vmi_class_type_info
// when the type info's vptr names its kind. Without symbols: a type info is
// known by the kind its vptr names (an import, or the runtime's own class
// names), a vtable by the type info in front of its functions.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_RTTI_H
#define KRAFTWERK_SERVICE_RTTI_H

#include "kraftwerk/Support/BinaryImage.h"

#include "llvm/ADT/StringRef.h"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace kraftwerk::service {

struct RttiBase {
  std::string name;     // demangled ("ns::Base")
  int32_t mdisp = 0;    // offset of the base subobject
  int32_t pdisp = -1;   // virtual base: vbtable offset (-1: not virtual)
  int32_t vdisp = 0;
  bool isVirtual() const { return pdisp >= 0; }
};

struct RttiVtable {
  uint64_t addr = 0;            // first slot
  uint64_t locator = 0;         // MSVC complete object locator (0: none)
  uint32_t offset = 0;          // subobject offset (0: primary)
  std::string forBase;          // the base this table is for (secondary tables)
  std::vector<uint64_t> slots;  // virtual functions (0: in another module)
};

struct RttiClass {
  std::string name;             // demangled ("ns::Foo", "std::vector<int>")
  std::string decorated;        // ".?AVFoo@ns@@" / "N2ns3FooE"
  uint64_t typeInfo = 0;        // type descriptor / typeinfo object
  bool isStruct = false;        // MSVC .?AU
  std::vector<RttiBase> bases;  // direct and indirect, in the compiler's order
  std::vector<RttiVtable> vtables;
};

/// The parse with labels for its data: vftables ("Foo::vftable"), complete
/// object locators and type descriptors.
struct RttiInfo {
  std::vector<RttiClass> classes;
  std::map<uint64_t, std::string> labels;
  /// Where a virtual function sits: class, vtable of it, slot.
  struct Slot { size_t cls; unsigned vtable, slot; };
  /// virtual function -> its slots (tables share functions: several)
  std::map<uint64_t, std::vector<Slot>> slotsOf;
  /// Placeholder names of virtual methods ("ns::Foo::M3": the class that
  /// introduces the method and its slot there), for functions every class
  /// holding them derives from one class (not shared stubs).
  std::map<uint64_t, std::string> methodNames;

  /// A direct or indirect base of a class, and where its subobject is
  /// (nullopt: a virtual base is on the way).
  struct Ancestor { size_t cls; std::optional<uint32_t> offset; };
  std::vector<std::vector<Ancestor>> ancestors; // per class
  std::vector<std::vector<size_t>> derived;     // per class: all below it
  std::map<std::string, size_t> byName;         // names of one class only
  std::map<uint64_t, std::pair<size_t, unsigned>> tableAt; // vtable -> class

  std::optional<size_t> find(llvm::StringRef name) const;
  bool isA(size_t cls, size_t base) const;
  /// Objects of the class start with a vftable pointer.
  bool polymorphic(size_t cls) const;
  /// The class of `this` in the virtual function at `fn`: the most basic one
  /// holding it.
  std::optional<size_t> classOfMethod(uint64_t fn) const;
  /// The functions a virtual call through slot `slot` of the vtable at
  /// `offset` in a `cls` object can reach: of the class and, unless `exact`,
  /// of every class derived from it. Pure virtual ones apart; empty when a
  /// table is not known.
  std::vector<uint64_t> targets(size_t cls, uint32_t offset, unsigned slot, bool exact) const;
  std::set<uint64_t> pureStubs; // __cxa_pure_virtual, _purecall
};

RttiInfo buildRttiInfo(const BinaryImage &image);

/// The same, made once per image.
std::shared_ptr<const RttiInfo> rttiInfo(const BinaryImage &image);

/// Every class the image's RTTI describes, sorted by name.
std::vector<RttiClass> parseRtti(const BinaryImage &image);

/// A C identifier for a demangled class name ("ns::Foo<int>" ->
/// "ns_Foo_int_").
std::string rttiIdentifier(llvm::StringRef name);

} // namespace kraftwerk::service

#endif
