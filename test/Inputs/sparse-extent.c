// A thunk whose jump goes far away to code without a symbol (obfuscated
// binaries are full of them): its extent spans the gap, but only its own
// instructions belong to it; see sparse-extent.test.
__attribute__((naked)) void thunk(void) {
  __asm__("jmp .Lfar\n"
          ".skip 0x10000, 0xcc\n"
          ".Lfar: movl $1, %eax\n"
          "ret\n");
}
