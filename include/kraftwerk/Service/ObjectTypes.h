//===- ObjectTypes.h - Classes of objects in lifted code -------*- C++ -*-===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// Which C++ class (Rtti.h) the objects in a function belong to, and where its
// virtual calls go. A class is known from a declared parameter type, from the
// methods and constructors an object is passed to and from the vftables stored
// into it; the most derived of them counts, classes that do not fit together
// give none. What a field points to or a call returns: ObjectFlow.h. A virtual call reaches the slot's function in that class or in
// one derived from it; an object made here and never shown to unknown code
// before has exactly its class.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_OBJECTTYPES_H
#define KRAFTWERK_SERVICE_OBJECTTYPES_H

#include "kraftwerk/Service/Rtti.h"

#include "llvm/IR/Function.h"

#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace kraftwerk::service {

/// The virtual functions of all vtables of the image by slot.
const std::vector<std::vector<uint64_t>> &virtualSlots(const BinaryImage &image);

/// The class a declared type names ("const ns::Foo &", "Foo *"), if the image
/// has type information for it.
std::optional<size_t> classOfType(const RttiInfo &rtti, llvm::StringRef type);

/// The class of `this` in the function at `addr`. `sure`: only if it cannot
/// be a static member function (an Itanium mangling does not tell).
std::optional<size_t> classOfThis(const BinaryImage &image, const RttiInfo &rtti, uint64_t addr,
                                  bool sure);

/// Whether a mangled name is that of a constructor or destructor.
bool isConstructor(llvm::StringRef symbol);

/// The parameter of the C view `f` of a method that is `this`: the one with
/// that name, else the first (ecx on i386: thiscall).
llvm::Argument *thisArgument(llvm::Function &f, const BinaryImage &image);

/// "read" of the method at `addr` ("~Foo", "M3" without a name).
std::string methodName(const BinaryImage &image, const RttiInfo &rtti, uint64_t addr,
                       const std::function<std::string(uint64_t)> &nameOf);

/// C view: finds the objects of `f`. An object's value or parameter is marked
/// `kraftwerk.object` {C name of its class, "poly" if it starts with a
/// vftable}; a virtual call `kraftwerk.vcall` {"Foo[3]", the function if there
/// is only one it can reach, else empty, the method}. `types`: the declared
/// types of the parameters ("" for none). Returns the number of calls marked.
unsigned markObjects(llvm::Function &f, uint64_t entry, const BinaryImage &image,
                     const std::vector<std::string> &types,
                     const std::function<std::string(uint64_t)> &nameOf);

} // namespace kraftwerk::service

#endif
