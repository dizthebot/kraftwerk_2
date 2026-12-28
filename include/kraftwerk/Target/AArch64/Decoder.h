//===- Decoder.h - AArch64 decoding through LLVM MC ------------*- C++ -*-===//
//
// LLVM's AArch64 MC disassembler with every extension enabled (+all), the
// instruction printer for listings, and register/opcode metadata. Semantics
// are keyed on MC opcode names (MCInstrInfo::getName), never on numeric
// opcodes, so they do not depend on LLVM's generated enums.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_TARGET_AARCH64_DECODER_H
#define KRAFTWERK_TARGET_AARCH64_DECODER_H

#include "llvm/ADT/ArrayRef.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/MC/MCInst.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

namespace llvm {
class MCInstrDesc;
}

namespace kraftwerk {
class BinaryImage;
}

namespace kraftwerk::a64 {

/// What an MC register is in the machine state.
struct RegRef {
  enum Kind {
    X,    // x0-x30 (idx), 64 bits
    W,    // w0-w30 (idx), low 32 bits of x
    SP,   // sp (64) / wsp (32)
    ZR,   // xzr (64) / wzr (32)
    V,    // b/h/s/d/q (idx): low `width` bits of v
    XPair, // xN_xN+1 (casp): 128 bits, xN in the low half
    WPair, // wN_wN+1: 64 bits, wN in the low half
    VTuple, // dN_.. / qN_.. (2-4 consecutive, wrapping at 31): count *
            // width bits, the first register lowest
    Unsupported
  } kind = Unsupported;
  unsigned idx = 0, width = 0;
  /// Pairs: the second register is xzr/wzr (reads 0, writes dropped).
  bool zrHigh = false;
  /// VTuple: the number of registers (`width` is the whole tuple).
  unsigned count = 1;
};

class Decoder {
public:
  /// A decoder for the calling thread (MC objects are created once per
  /// thread).
  static Decoder &get();
  ~Decoder();

  /// Decodes one instruction (4 bytes). False if the bytes are not a valid
  /// A64 instruction.
  bool decode(llvm::ArrayRef<uint8_t> bytes, uint64_t addr, llvm::MCInst &inst);
  /// Assembly text as llvm-objdump prints it, branch targets absolute.
  std::string print(const llvm::MCInst &inst, uint64_t addr);
  llvm::StringRef opcodeName(unsigned opcode) const;
  /// Opcode with this name, if any (forms assembled for the difftest).
  std::optional<unsigned> opcodeNamed(llvm::StringRef name) const;
  unsigned numOpcodes() const;
  const llvm::MCInstrDesc &desc(unsigned opcode) const;
  /// Direct target of a branch or call (pc-relative immediate).
  std::optional<uint64_t> branchTarget(const llvm::MCInst &inst,
                                       uint64_t addr) const;
  /// The address an adr/adrp computes or a literal load reads.
  std::optional<uint64_t> pcRelativeRef(const llvm::MCInst &inst,
                                        uint64_t addr) const;
  RegRef reg(unsigned mcReg) const;
  llvm::StringRef regName(unsigned mcReg) const;

private:
  Decoder();
  struct Impl;
  std::unique_ptr<Impl> impl;
};

/// The import or GOT slot the register of the `blr` or `br` at `addr` was
/// loaded from (`adrp xm, page; ldr xn, [xm, #offset]; ...; blr xn`: imports
/// of a PE file, -fno-plt), if every way there from the adrp is that one.
std::optional<uint64_t> callSlot(const BinaryImage &image, uint64_t addr);

} // namespace kraftwerk::a64

#endif
