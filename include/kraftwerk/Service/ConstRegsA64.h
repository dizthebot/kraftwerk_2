//===- ConstRegsA64.h - Constant registers of an AArch64 function -*- C++ -*-===//
//
// Which registers hold a known address, or the value of a memory slot at a
// known address, before each instruction of one AArch64 function. A forward
// data flow: a value is known only when it is known on every path from the
// entry that the function's extent has (one address, or one of a few).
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
    static constexpr unsigned MaxAddresses = 4;
    Kind kind = Kind::Unknown;
    /// `at[0]` plus something unknown: an element of a table there.
    bool indexed = false;
    uint8_t n = 0;
    /// The address, or the slot the 8 bytes were loaded from. An address
    /// (not indexed) may be one of up to four, ascending.
    std::array<uint64_t, MaxAddresses> at{};
    static Value of(Kind k, uint64_t a, bool indexed = false) { return {k, indexed, 1, {a}}; }
    bool operator==(const Value &o) const {
      return kind == o.kind && indexed == o.indexed && n == o.n && at == o.at;
    }
    /// Exactly one address, or one table.
    bool single(Kind k) const { return kind == k && n == 1; }
    /// Either of the two: unknown when they do not go together.
    static Value either(const Value &a, const Value &b);
  };
  /// Where a load or store goes; indexed: an element of the table at `at`.
  struct Access {
    uint64_t at = 0;
    bool indexed = false;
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

  /// What a load or store accesses, when its address is a constant or a
  /// constant and an index.
  static std::optional<Access> accessed(const Insn &in, const State &s);
};

} // namespace kraftwerk::service

#endif
