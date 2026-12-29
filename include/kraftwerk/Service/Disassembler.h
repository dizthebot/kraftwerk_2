//===- Disassembler.h - Instruction listing for the UI and tools -*- C++ -*-===//
//
// Zydis decoding and Intel formatting for listings (kraftwerk-server and the
// agent tools): instruction text, bytes, branch targets and RIP-relative
// references, plus a recursive-descent walk that finds the instructions and
// extent of a function.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_SERVICE_DISASSEMBLER_H
#define KRAFTWERK_SERVICE_DISASSEMBLER_H

#include "kraftwerk/Support/BinaryImage.h"

#include <unordered_set>
#include <Zydis/Zydis.h>

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace kraftwerk::service {

struct Insn {
  enum class Kind { Other, Jump, CondJump, Call, Ret, IndirectJump, IndirectCall, Invalid, Trap, Data };
  uint64_t addr = 0;
  unsigned length = 0;
  Kind kind = Kind::Other;
  std::string mnemonic;
  std::string text;           // full Intel syntax, e.g. "mov rax, [rip+0x10]"
  std::vector<uint8_t> bytes;
  std::optional<uint64_t> target; // direct branch or call target
  /// Absolute address of a RIP-relative operand; AArch64 also: the slot a
  /// blr or br goes through (a64::callSlot).
  std::optional<uint64_t> memRef;
  /// x86: an absolute address in an immediate or a base-less memory operand
  /// (non-PIE code loads string addresses this way); a reference only if it
  /// points into the image (the caller checks).
  std::optional<uint64_t> absRef;

  bool endsFlow() const {
    return kind == Kind::Jump || kind == Kind::Ret ||
           kind == Kind::IndirectJump || kind == Kind::Invalid ||
           kind == Kind::Trap;
  }
};

struct FunctionExtent {
  uint64_t entry = 0;
  uint64_t end = 0;                 // one past the highest instruction byte
  std::set<uint64_t> instructions;  // addresses reached from the entry
  std::set<uint64_t> calls;         // direct call targets
  std::set<uint64_t> tailCalls;     // jumps to other known function starts
  std::set<std::pair<uint64_t, uint64_t>> tableEdges; // jump of a jump table -> case
  std::vector<std::string> tags;    // detected feature tags (aes, sha256, vm, ...)
  bool truncated = false;           // stopped at the instruction cap
  bool exact = false;               // ends where function discovery found it
};

class Disassembler {
public:
  Disassembler();

  /// Decodes one instruction at `addr` (invalid bytes give Kind::Invalid
  /// with length 1 and a `db` line).
  Insn decode(const BinaryImage &image, uint64_t addr) const;
  /// `count` instructions decoded linearly from `addr`, stopping at the end
  /// of the segment.
  std::vector<Insn> linear(const BinaryImage &image, uint64_t addr,
                           unsigned count) const;
  /// If `in` is an AArch64 PC-relative literal load (`ldr`/`ldrsw` of a
  /// label), the width in bytes of the datum it reads from the code (a
  /// literal pool, which a linear decode would otherwise mistake for
  /// instructions); 0 otherwise. `in.memRef` is the slot's address.
  static unsigned literalPoolWidth(const Insn &in);
  /// Instructions reachable from `entry` through fall-through and direct
  /// jumps (calls are not followed, indirect jumps end a path, and jumps to
  /// other known function starts are tail calls). When `detectTags` is true,
  /// populates `tags` with detected crypto/VM/obfuscation/system features.
  /// With `starts` (call targets and known starts), a path also ends at one
  /// right behind a call: compilers put another function there only when the
  /// call does not return. So do calls of imports that never return.
  FunctionExtent walk(const BinaryImage &image, uint64_t entry,
                      unsigned maxInstructions = 20000,
                      bool detectTags = false,
                      const std::unordered_set<uint64_t> *starts = nullptr) const;

private:
  ZydisDecoder dec, dec32;
  ZydisFormatter fmt;
};

} // namespace kraftwerk::service

#endif
