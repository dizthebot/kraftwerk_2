//===- WideReturns.cpp - `ret imm16` as x86 CPUs run it -------------------===//

#include "kraftwerk/Emu/WideReturns.h"

#include <unicorn/unicorn.h>

using namespace kraftwerk;

bool WideReturns::attach(uc_struct *engine, bool is32) {
  uc = engine;
  mode32 = is32;
  uc_hook h;
  return uc_hook_add(uc, &h, UC_HOOK_BLOCK, (void *)&WideReturns::onBlock, this,
                     1, 0) == UC_ERR_OK;
}

void WideReturns::arrive(uint64_t pc) {
  if (!pending)
    return;
  const int reg = mode32 ? UC_X86_REG_ESP : UC_X86_REG_RSP;
  const unsigned bytes = mode32 ? 4 : 8;
  const uint64_t mask = mode32 ? 0xffffffffull : ~0ull;
  const uint64_t dropped = 0x10000 - pending; // how far down it went
  pending = 0;
  uint64_t sp = 0, to = 0;
  uc_reg_read(uc, reg, &sp);
  // The last bytes of the block may have been part of another instruction:
  // a return took its target from right there.
  if (uc_mem_read(uc, (sp + dropped - bytes) & mask, &to, bytes) != UC_ERR_OK ||
      to != pc)
    return;
  sp = (sp + 0x10000) & mask;
  uc_reg_write(uc, reg, &sp);
}

void WideReturns::finish() {
  uint64_t pc = 0;
  uc_reg_read(uc, mode32 ? UC_X86_REG_EIP : UC_X86_REG_RIP, &pc);
  arrive(pc);
}

void WideReturns::onBlock(uc_struct *uc, uint64_t addr, uint32_t size,
                          void *self) {
  auto &me = *static_cast<WideReturns *>(self);
  me.arrive(addr);
  uint8_t end[3];
  if (size >= 3 && uc_mem_read(uc, addr + size - 3, end, 3) == UC_ERR_OK &&
      end[0] == 0xc2 && end[2] >= 0x80)
    me.pending = uint16_t(end[1] | end[2] << 8);
}
