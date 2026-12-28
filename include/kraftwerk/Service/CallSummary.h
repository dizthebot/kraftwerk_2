//===- CallSummary.h - C-level summary of a lifted function ----*- C++ -*-===//
//
// What a caller needs to know about a callee under a calling convention:
// how many argument registers (as a C-style prefix) and stack arguments it
// reads and whether it returns rax. Computed by lifting the callee
// (LiftPipeline.h, summarizeFunction) or taken from a table of imports.
// A summary that is not `complete` must not be used to drop arguments.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_CALLSUMMARY_H
#define KRAFTWERK_SERVICE_CALLSUMMARY_H

#include "kraftwerk/Target/X86/Passes.h"

#include "llvm/ADT/StringRef.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <utility>

namespace kraftwerk::service {

struct CallSummary {
  unsigned intArgs = 0;   // rcx, rdx, r8, r9 / rdi, rsi, rdx, rcx, r8, r9
  unsigned fpArgs = 0;    // xmm0.. (prefix)
  unsigned stackArgs = 0; // 8-byte stack argument slots read
  bool returnsRax = false;
  /// The result is in two registers: 64 bits in r0:r1 (eax:edx), 128 in
  /// rax:rdx (x0:x1).
  bool returnsPair = false;
  /// The width of a floating-point result in xmm0 (v0, fa0): float (32),
  /// double (64), a vector (128). With returnsRax: a struct of an integer in
  /// rax and a floating-point value in xmm0.
  unsigned returnsFP = 0;
  /// The registers from xmm0 (v0, fa0) on it takes (a struct of doubles).
  unsigned fpRegs = 1;
  bool complete = false;  // trustworthy: lifted without gaps, convention kept
  /// x86: the general-purpose registers (bit i: state value i) it reads
  /// although they pass no argument, if that is all that keeps it from being
  /// complete: a helper with instructions of its caller. Callers pass them
  /// behind the arguments.
  uint32_t alsoReads = 0;
  /// Everything it reads is known.
  bool argumentsKnown() const { return complete || alsoReads; }
  /// A variadic function (SysV va_start save area): intArgs and fpArgs are
  /// the named arguments; a caller passes more (the GPRs it sets, al
  /// vector registers).
  bool variadic = false;
  /// A variadic import with a printf/scanf format parameter: its index in
  /// the integer argument registers (Win64: its position), -1 if none; a
  /// constant format at the call gives the extra arguments exactly.
  /// Win64: bit j set when argument position j is a float (xmm_j, not the
  /// integer register); positions below max(intArgs, fpArgs) not set are
  /// integers.
  unsigned winFloatPositions = 0;
  int formatArg = -1;
  bool formatScanf = false, formatWide = false;
  /// From the analysis before one lift, which stops a few levels down: its own
  /// callees may have been unknown. Shown, but no other lift relies on it.
  bool provisional = false;
  std::string source;     // "lifted", "import", or why it is unknown
  /// Callees that got an argument register (state value) as it came in and may
  /// take it, as they or what they call had no summary: only they tell whether
  /// it is an argument here (not stored).
  std::set<std::pair<uint64_t, unsigned>> passedOnTo;
  /// Some arguments are only registers handed on to an unknown callee because
  /// other calls set as many (not stored).
  bool guessed = false;
  bool operator==(const CallSummary &o) const {
    auto all = [](const CallSummary &s) {
      return std::tie(s.intArgs, s.fpArgs, s.stackArgs, s.returnsRax, s.returnsPair, s.returnsFP, s.fpRegs,
                      s.complete, s.alsoReads, s.variadic, s.winFloatPositions, s.formatArg, s.formatScanf,
                      s.formatWide, s.provisional, s.source, s.passedOnTo, s.guessed);
    };
    return all(*this) == all(o);
  }
  /// "i64 (rcx, rdx, xmm0, stack+1)" style prototype.
  std::string prototype(x86::Convention conv) const;
};

/// What is open where a function hands argument registers on (`passedOnTo`).
std::string passedOnNote(const std::set<std::pair<uint64_t, unsigned>> &to);

/// Summary of the function at a call target (nullopt: unknown).
using SummaryLookup = std::function<std::optional<CallSummary>(uint64_t)>;

struct Prototype;
class PrototypeDB;

/// The summary of an import by name ("kernel32.dll!Sleep", "Sleep", or a
/// C++ mangled name): from the platform header prototypes in `db` (the
/// binary's, PrototypeDB::forImage; null: by convention), else a small
/// built-in Windows API table.
std::optional<CallSummary> importSummary(llvm::StringRef name,
                                         x86::Convention conv,
                                         const PrototypeDB *db = nullptr);

/// Argument registers, stack slots and rax return of a C prototype under
/// `conv` (Win64 assigns registers by position, SysV per class).
CallSummary summaryFromPrototype(const Prototype &p, x86::Convention conv);
/// The extra arguments a printf (scanf) format asks for, in order: true for
/// a floating-point one. nullopt if it cannot tell (long double, %n$, ...).
std::optional<std::vector<bool>> formatArguments(llvm::StringRef format, bool scanf);
/// Per thread: whether signature analysis types other virtual calls by the
/// union of the functions some vtable of the image has in their slot (on by
/// default; the first, bottom-up analysis pass turns it off so its results
/// do not depend on which slot functions happen to be summarized already).
void setVtableUnion(bool on);

} // namespace kraftwerk::service

#endif
