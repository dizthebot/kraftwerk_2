// A dense switch over an index masked into a proven range [0, 7]: at -O2 the
// compiler emits a jump table and an indirect jump, with no
// reachable default (the `& 7` makes every other value impossible, so the C
// `default` is `__builtin_unreachable`). The resolver reads all eight table
// entries, every one a code address inside the range, so the jump is
// complete and the lifted switch needs no fallback: it must not print a
// `jump_indirect(...) /* unresolved */` default. Distinct non-inlinable
// callees keep eight separate case targets.
#define NI __attribute__((noinline))
long NI f0(long a) { return a + 1; }
long NI f1(long a) { return a * 2; }
long NI f2(long a) { return a - 3; }
long NI f3(long a) { return a ^ 4; }
long NI f4(long a) { return a | 5; }
long NI f5(long a) { return a & 6; }
long NI f6(long a) { return a << 1; }
long NI f7(long a) { return a >> 2; }

long NI pick(unsigned long x, long a) {
  switch (x & 7) {
  case 0: return f0(a);
  case 1: return f1(a);
  case 2: return f2(a);
  case 3: return f3(a);
  case 4: return f4(a);
  case 5: return f5(a);
  case 6: return f6(a);
  case 7: return f7(a);
  }
  __builtin_unreachable();
}

int _start(void) { return (int)pick(3, 9); }
