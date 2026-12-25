//===- ArgNotes.h - Typed call arguments in the disassembly ------*- C++ -*-===//
//
// For calls to functions with a prototype (imports, import thunks, named
// functions the headers declare, C++ manglings): the instruction that sets
// each argument register or outgoing stack slot, found backwards in
// straight-line code before the call, and a note for it:
//
//   mov r8d, 0x01        ; dwShareMode = FILE_SHARE_READ
//   xor r9d, r9d         ; lpSecurityAttributes = NULL
//   lea rcx, [rsp+0x40]  ; lpStartupInfo (LPSTARTUPINFOW)
//
// Conventions: Win64, SysV x86-64, i386 (cdecl and stdcall: pushes and
// [esp+N] stores), AAPCS64.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_ARGNOTES_H
#define KRAFTWERK_SERVICE_ARGNOTES_H

#include "kraftwerk/Service/Disassembler.h"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace kraftwerk {
class BinaryImage;
}

namespace kraftwerk::service {

class Session;
class TypeLibrary;

/// Notes by instruction address for the calls in `insns` (in address
/// order; a gap between two instructions ends straight-line code).
std::map<uint64_t, std::string> callArgumentNotes(Session &s,
                                                  const std::vector<const Insn *> &insns);

namespace argnotes {
/// The register family of an x86 or AArch64 register name ("r8d" -> "r8",
/// "ecx" -> "rcx", "w2" -> "x2", "xmm1" -> "xmm1", "s0" -> "v0"); empty if
/// it is none.
std::string family(llvm::StringRef reg);
/// The operands of an Intel/AArch64 instruction text, split at top-level
/// commas ("mov dword ptr [rsp+0x20], 0x03" -> {"dword ptr [rsp+0x20]",
/// "0x03"}).
std::vector<std::string> operands(llvm::StringRef text, llvm::StringRef mnemonic);
/// 1 for a narrow, 2 for a wide character pointer type (spelling as in the
/// library, "LPCWSTR", "const char *"), else 0.
unsigned charPointer(const TypeLibrary *lib, llvm::StringRef spelling);
/// The NUL-terminated string at `addr` (`unit` bytes per character, at
/// most 200) if it is printable ASCII (tabs and newlines too).
std::optional<std::string> cString(const BinaryImage &image, uint64_t addr, unsigned unit);
/// Strict string detection for untyped constant addresses: data holding at
/// least 3 printable ASCII characters followed by NUL (`unit` = 1 narrow,
/// 2 UTF-16LE). In an executable segment only on AArch64, where no known
/// function starts; at least 5 if an instruction could be there (aligned).
std::optional<std::string> autoString(const BinaryImage &image, uint64_t addr, unsigned unit);
} // namespace argnotes

} // namespace kraftwerk::service

#endif
