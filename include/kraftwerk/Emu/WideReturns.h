//===- WideReturns.h - `ret imm16` as x86 CPUs run it -----------*- C++ -*-===//
//
// Unicorn sign-extends the operand of `ret imm16`; CPUs zero-extend it. An
// operand of 0x8000 or more (some protectors use such returns for jumps)
// leaves rsp 0x10000 too low. WideReturns corrects it where such a return
// arrives.
//
//===----------------------------------------------------------------------===//

#ifndef KRAFTWERK_EMU_WIDERETURNS_H
#define KRAFTWERK_EMU_WIDERETURNS_H

#include <cstdint>

struct uc_struct;

namespace kraftwerk {

class WideReturns {
public:
  /// Watches `uc` (x86) from now on; add it before other block hooks, which
  /// see the right rsp then. Must live as long as emulation runs.
  bool attach(uc_struct *uc, bool mode32 = false);

  /// After uc_emu_start: the last return may have gone to where it stopped.
  void finish();

private:
  static void onBlock(uc_struct *uc, uint64_t addr, uint32_t size, void *self);
  void arrive(uint64_t pc);

  uc_struct *uc = nullptr;
  bool mode32 = false;
  uint16_t pending = 0; // the operand, if the last block may end in one
};

} // namespace kraftwerk

#endif // KRAFTWERK_EMU_WIDERETURNS_H
