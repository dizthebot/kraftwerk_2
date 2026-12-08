typedef long (*fn)(long, long, long, long, long);
volatile int g_mode;
__attribute__((noinline)) long target_a(long a, long b, long c, long d, long e) { return a + b + e; }
__attribute__((noinline)) long target_b(long a, long b, long c, long d, long e) { return a - b + e; }
__attribute__((noinline)) long target_c(long a, long b, long c, long d, long e) { return a ^ b ^ e; }
__attribute__((noinline)) long helper(long a, long b) { return a * b; }
__attribute__((noinline)) void die(void) { for (;;) ; }
__attribute__((noinline)) long dispatch(long a, long b) {
  long r = helper(a, b);
  int m = g_mode;
  fn p;
  if (m < 4) {
    if (m == 3) p = target_a;
    else if (m < 2) { die(); __builtin_unreachable(); }
    else p = target_b;
  } else p = target_c;
  fn volatile q = p;   /* keep the call indirect, as in the sample */
  return q(a, (unsigned)b, 0, 0, r) * 3 + g_mode;
}
void _start(void) { dispatch(1, 2); }
