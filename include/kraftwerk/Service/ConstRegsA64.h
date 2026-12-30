//===- ConstRegsA64.h - Constant registers of an AArch64 function -*- C++ -*-===//
//
// Which registers hold a known address, or the value of a memory slot at a
// known address, before each instruction of one AArch64 function. A forward
// data flow: a value is known only when it is the same on every path from
// the entry that the function's extent has.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_CONSTREGSA64_H
#define KRAFTWERK_SERVICE_CONSTREGSA64_H

#include "kraftwerk/Service/Disassembler.h"

#include "llvm/ADT/STLFunctionalExtras.h"
#include "llvm/ADT/StringRef.h"

#include <array>
#include <map>

namespace kraftwerk::service {

class ConstRegsA64 {
public:
  struct Value {
    enum class Kind : uint8_t { Unknown, Address, Loaded };
    Kind kind = Kind::Unknown;
    uint64_t at = 0; // the address, or the slot the 8 bytes were loaded from
    bool operator==(const Value &o) const { return kind == o.kind && at == o.at; }
  };
  /// x0 .. x30
  struct State {
    std::array<Value, 31> regs;
    /// What `reg` ("x9") holds; unknown for w registers, sp and xzr.
    Value get(llvm::StringRef reg) const;
  };

  /// Calls `visit` with what is known before each of `insns` (in address
  /// order). Those outside `ext` (reached by a walk that ran on past the
  /// function's end) start with nothing known.
  static void run(const std::vector<Insn> &insns, const FunctionExtent &ext,
                  llvm::function_ref<void(const Insn &, const State &before)> visit);

  /// The address a load or store accesses, when it is a constant; nothing
  /// for an index register.
  static std::optional<uint64_t> accessed(const Insn &in, const State &s);
};

} // namespace kraftwerk::service

#endif
