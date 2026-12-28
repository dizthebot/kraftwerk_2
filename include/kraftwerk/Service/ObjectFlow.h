//===- ObjectFlow.h - Classes of pointer fields and results ----*- C++ -*-===//
//
// Kraftwerk™ © 2026 Peter Garba
//
// Which C++ class (Rtti.h) the object has that a field points to or a
// function returns. Declared types (debug info, MSVC manglings, prototypes
// the user applied) tell for sure. Else the machine code does: a function
// returns what reaches its return instructions; a field holds what the
// methods of its class, of the bases and derived classes and whatever puts
// one of their vftables into an object store there. Other code may store
// something else into a field, so a class found that way is only likely.
//
// x86-64 and AArch64; elsewhere only declared types count.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_OBJECTFLOW_H
#define KRAFTWERK_SERVICE_OBJECTFLOW_H

#include "kraftwerk/Service/Prototypes.h"
#include "kraftwerk/Service/Rtti.h"

#include "llvm/ADT/ArrayRef.h"

#include <map>
#include <memory>
#include <optional>
#include <set>

namespace kraftwerk::service {

struct KnownClass {
  size_t cls = 0;
  bool sure = false;  // declared, or on every path of the code
  bool exact = false; // made there: no derived class
  bool operator==(const KnownClass &o) const {
    return cls == o.cls && sure == o.sure && exact == o.exact;
  }
};

/// Answers for one lift: what it found is kept, the declared types may change
/// before the next one. (The code's own facts are kept with the image.)
class ObjectFlow {
public:
  explicit ObjectFlow(const BinaryImage &image);
  ~ObjectFlow();
  /// The object the pointer at `offset` in a `cls` object points to.
  std::optional<KnownClass> field(size_t cls, int64_t offset);
  /// The object the function at `addr` returns a pointer to.
  std::optional<KnownClass> returned(uint64_t addr);
  /// The same for a call that reaches one of several functions.
  std::optional<KnownClass> returned(llvm::ArrayRef<uint64_t> fns);

private:
  struct Impl;
  std::unique_ptr<Impl> impl;
};

/// The class the function at `addr` makes of its first argument: of the
/// vftable it stores (looked for near its start).
std::optional<size_t> constructedClass(const BinaryImage &image, const RttiInfo &rtti,
                                       uint64_t addr);

/// Whether `name` is that of operator new or malloc.
bool isAllocator(llvm::StringRef name);

/// System V x86-64: whether a function whose mangled name leaves its result
/// open returns a class through memory: it gets the address in front of its
/// declared parameters (`this` comes second) and returns it. From its code at
/// `addr`; for an import (nullopt), from what its callers pass.
bool returnsClassByAddress(const BinaryImage &image, const Prototype &proto,
                           llvm::StringRef symbol, std::optional<uint64_t> addr);

/// The argument registers (bits: state indices) the function at `addr` reads
/// itself as they came in; nullopt where that is not clear, and on other
/// architectures than x86-64 and AArch64.
std::optional<uint32_t> argumentRegistersRead(const BinaryImage &image, uint64_t addr);

// Defined in LiftPipeline.cpp:

/// The prototype of an import by name, as declaredPrototype.
std::optional<Prototype> importPrototype(const BinaryImage &image, llvm::StringRef name);

/// The prototype the function at `addr` has of its own: applied by the user or
/// from debug info, from its mangled name, or of a C function the headers know.
std::optional<Prototype> declaredPrototype(const BinaryImage &image, uint64_t addr);
/// Its argument registers (state indices) that hold objects of known classes.
std::map<unsigned, size_t> declaredArgumentClasses(const BinaryImage &image, uint64_t addr);

} // namespace kraftwerk::service

#endif
