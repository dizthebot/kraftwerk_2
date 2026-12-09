// Function discovery input: built stripped, with and without unwind
// tables. Every function here must be found, with nothing in between:
// - handlers reached only through a pointer table (no direct call),
// - a switch compiled to a jump table (its cases are not functions),
// - a function that never returns (callers end there; the code after the
//   call is the next function, not more of the caller),
// - a tail call, and a thunk that jumps to the function after it.
extern void exit(int) __attribute__((noreturn));

__attribute__((noinline)) static int h_add(int a, int b) { return a + b; }
__attribute__((noinline)) static int h_sub(int a, int b) { return a - b; }
__attribute__((noinline)) static int h_mul(int a, int b) { return a * b * 3 + 1; }
__attribute__((noinline)) static int h_xor(int a, int b) { return (a ^ b) + 7; }

typedef int (*op)(int, int);
op table[] = {h_add, h_sub, h_mul, h_xor};

__attribute__((noinline, noreturn)) static void fatal(int code) {
  volatile int sink = code * 5;
  (void)sink;
  exit(code + 1);
}

__attribute__((noinline)) static int checked(int x) {
  if (x < 0)
    fatal(x);
  return x * 2;
}

__attribute__((noinline)) static int classify(unsigned k, int v) {
  switch (k) {
  case 0: return v + 11;
  case 1: return v * 13;
  case 2: return v - 17;
  case 3: return v ^ 19;
  case 4: return v | 23;
  case 5: return v & 29;
  case 6: return v << 3;
  case 7: return v >> 2;
  case 8: return -v;
  default: return 0;
  }
}

__attribute__((noinline)) static int tail(int x) { return classify((unsigned)x & 7, x); }

int dispatch(unsigned i, int a, int b) {
  return table[i & 3](a, b) + checked(a) + tail(b);
}
