//===- Prototypes.h - C prototypes and types from system headers -*- C++ -*-===//
//
// Function prototypes, records, typedefs and enums of one platform, as the
// lifter sees them: a view of a TypeLibrary (data/types, generated from the
// platform headers), converted per entry on first use. C++ names are typed
// from their mangling instead (MSVC and Itanium).
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_PROTOTYPES_H
#define KRAFTWERK_SERVICE_PROTOTYPES_H

#include "kraftwerk/Target/X86/Passes.h"

#include "llvm/ADT/StringRef.h"

#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace kraftwerk {
class BinaryImage;
}

namespace kraftwerk::bpf {
struct BtfInfo;
}

namespace kraftwerk::service {

class TypeLibrary;

/// Registers function prototypes and struct layouts parsed from an eBPF `.BTF`
/// section so lifted code gets typed parameters and struct field accesses.
void registerBtfTypes(const bpf::BtfInfo &btf);

/// A C type as the calling convention sees it.
struct CType {
  enum Class { Int, FP, Record, Void };
  std::string spelling; // as written in the header ("LPCWSTR")
  Class cls = Int;
  unsigned size = 0;    // bytes (0: unknown)
  bool pointer = false; // canonically a pointer (or reference/array)
};

struct Prototype {
  std::string name;
  CType ret;
  std::vector<std::pair<std::string, CType>> params; // name (may be empty), type
  bool variadic = false;
  /// Whether the first parameter is a C++ `this` (from a mangled name).
  bool hasThis = false;
  /// C++: a by-value class return through a hidden pointer argument.
  bool hiddenReturn = false;
  /// The return type is not known (Itanium manglings of non-template
  /// functions do not encode it): `ret` is a placeholder.
  bool retUnknown = false;
  std::string source; // "win64 headers", "msvc mangling", ...
  /// "HANDLE CreateFileW(LPCWSTR, DWORD, ...)".
  std::string text() const;
};

struct RecordField {
  std::string name;
  CType type;
  int64_t bitOffset = -1;
  /// An array field: its element size and count (0 if not an array), and
  /// the element's fields if it is a record (offsets within the element).
  unsigned elemSize = 0, count = 0;
  std::vector<RecordField> elemFields;
};

struct RecordType {
  std::string name;
  bool isUnion = false;
  unsigned size = 0, align = 0;
  std::vector<RecordField> fields; // nested records flattened ("Misc.VirtualSize")
  /// The access path of the byte at `offset` where a field or array element
  /// starts ("OptionalHeader.Magic", "szName[3]"; the last of union members
  /// at the same offset); empty if none.
  std::string fieldAt(int64_t offset) const;
  /// fieldAt over a field list (a record's, or an array element's).
  static std::string fieldAt(const std::vector<RecordField> &fields, int64_t offset);
  /// fieldAt for an access of `bytes`: of union members starting there,
  /// the scalar one of that size ("TickCountQuad" for 8 bytes at a union
  /// of KSYSTEM_TIME and ULONG64); else as fieldAt.
  std::string fieldAt(int64_t offset, unsigned bytes) const;
  /// The scalar field whose bytes hold `offset` past its start (a byte of
  /// "NtMajorVersion"): its path and how far in; nullopt if none.
  std::optional<std::pair<std::string, int64_t>> containingField(int64_t offset) const;
  /// Multi-line C definition with offsets as comments.
  std::string text() const;
};

/// The prototype database of one platform (loaded on first use).
class PrototypeDB {
public:
  /// The database of a type library ("windows-x86", see
  /// Session::typeLibraryName); a missing library falls back to the nearest
  /// one (windows-x64 for Windows, linux-x86 for 32-bit ARM, else linux-x64).
  static const PrototypeDB &forLibrary(llvm::StringRef name);
  /// The database of a binary's platform and architecture.
  static const PrototypeDB &forImage(const BinaryImage &image);
  /// windows-x64 for Convention::Win64, linux-x64 otherwise. Prefer
  /// forLibrary with the binary's library: this one knows no i386 or arm64.
  static const PrototypeDB &forConvention(x86::Convention conv);

  /// By plain name; "dll!name" and "__imp_name" are accepted. C++ mangled
  /// names are typed from their mangling.
  std::optional<Prototype> function(llvm::StringRef name) const;
  const RecordType *record(llvm::StringRef name) const;
  /// Follows typedefs to a record ("STARTUPINFOW", "LPSTARTUPINFOW" gives
  /// the pointee for pointer typedefs when `throughPointer`).
  const RecordType *recordForType(llvm::StringRef name,
                                  bool throughPointer = false) const;
  std::optional<CType> typedefOf(llvm::StringRef name) const;
  const std::vector<std::pair<std::string, int64_t>> *
  enumConstants(llvm::StringRef name) const;

  /// Names starting with `prefix` (functions, then types), at most `limit`.
  std::vector<std::string> search(llvm::StringRef prefix,
                                  unsigned limit = 50) const;

  /// Types the user applied (a project's overlay, TypeLibrary::Applied):
  /// the prototype of the function at `addr`; globals; a function's stack
  /// variables (offset from the stack pointer on entry).
  std::optional<Prototype> functionAt(uint64_t addr) const;
  struct AppliedVar {
    uint64_t addr = 0;  // global
    int64_t offset = 0; // local
    std::string type;   // spelling ("struct config", "DWORD [4]")
    unsigned size = 0;
    const RecordType *rec = nullptr; // the record, if it is one
    std::string var;    // the variable's name (may be empty)
    std::string key;    // temporary: its stable key (VarNames.h) or printer name
  };
  std::vector<AppliedVar> appliedGlobals() const;
  std::vector<AppliedVar> appliedLocals(uint64_t func) const;
  /// Types of a function's pseudo C temporaries ("var:FUNC:KEY").
  std::vector<AppliedVar> appliedTemps(uint64_t func) const;

  bool loaded() const { return lib != nullptr; }
  /// The type library behind it (null if none loads).
  const TypeLibrary *library() const { return lib; }

private:
  PrototypeDB() = default;
  std::optional<Prototype> libraryFunction(llvm::StringRef name) const;

  const TypeLibrary *lib = nullptr;
  // Converted entries (nullopt: looked up, absent). Map nodes are stable,
  // so pointers into them stay valid.
  mutable std::mutex cacheMu;
  mutable std::map<std::string, std::optional<Prototype>, std::less<>> functionCache;
  mutable std::map<std::string, std::optional<RecordType>, std::less<>> recordCache;
  mutable std::map<std::string, std::optional<std::vector<std::pair<std::string, int64_t>>>,
                   std::less<>>
      enumCache;
};

/// Types a C++ mangled name (MSVC "?..." or Itanium "_Z...") from the
/// mangling alone; nullopt if it is not a function or cannot be parsed.
std::optional<Prototype> prototypeFromMangledName(llvm::StringRef name);

} // namespace kraftwerk::service

#endif
