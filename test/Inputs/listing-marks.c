// Listing marks (u / c): a jump with junk behind it, as obfuscators leave
// between thunks, and code in a data section; see listing-marks.test.
void target(void) {}
__attribute__((naked)) void thunk(void) {
  __asm__("jmp target\n"
          ".byte 0x2e, 0x27, 0xc5, 0x59, 0x68, 0x62, 0x90, 0x56, 0x90\n"
          "int3\n int3\n int3\n int3\n");
}
__attribute__((used)) const unsigned char code_in_data[] = {
    0x31, 0xc0, // xor eax, eax
    0xc3,       // ret
    0x11, 0x22, 0x33, 0x44};
