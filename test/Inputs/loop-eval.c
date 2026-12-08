// An integrity check over constant data, computed at lift time, and xmm0
// read after a call that returns in rax; see loop-eval.test.
#define MS __attribute__((ms_abi))
void *__kraftwerk_iat[1] = {0};
typedef MS unsigned (*last_error_fn)(void);

// Weak: the compiler may not fold the sum itself; the image has the bytes.
__attribute__((weak)) const unsigned char table[64] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
    49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64};

MS int checked(int x) {
  unsigned long long sum = 0;
  for (int i = 0; i < 64; i += 4)
    sum += *(const unsigned *)(table + i);
  return sum == 0x2221201f0ull ? x + 1 : -1;
}

// Returns in rax; xmm0 holds what the import left.
__attribute__((ms_abi, noinline)) unsigned long long ticks(void) {
  return ((last_error_fn)__kraftwerk_iat[0])() * 3ull;
}
double saved;
__attribute__((naked)) void store_xmm0(void) {
  __asm__("sub $0x28, %rsp\n"
          "call ticks\n"
          "movsd %xmm0, saved(%rip)\n"
          "add $0x28, %rsp\n"
          "ret\n");
}

// The same over writable data: the program may change it (not computed
// unless the binary is a snapshot).
__attribute__((weak)) unsigned char wtable[64] = {1, 2, 3, 4};
MS int checked_writable(int x) {
  unsigned long long sum = 0;
  for (int i = 0; i < 64; i += 4)
    sum += *(const unsigned *)(wtable + i);
  return sum == 0x4030201ull ? x + 1 : -1;
}
