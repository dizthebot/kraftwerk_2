// Arguments handed on untouched through many calls: only the function at the
// end shows what they are.
#define N __attribute__((noinline))
#define HAND(a, b) N void a(int x, int y) { b(x, y); sink = 8; }
#define TEN(p, q)                                                              \
  HAND(p##0, q##9) HAND(p##1, p##0) HAND(p##2, p##1) HAND(p##3, p##2)          \
  HAND(p##4, p##3) HAND(p##5, p##4) HAND(p##6, p##5) HAND(p##7, p##6)          \
  HAND(p##8, p##7) HAND(p##9, p##8)
volatile int sink, sink2;
N void z9(int a, int b) { sink = a; sink2 = b; }
TEN(a, z) TEN(b, a) TEN(c, b) TEN(d, c)
// Hands its arguments to itself and to a chain of its own.
N void e0(int a, int b) { sink2 = a; sink = b; }
HAND(e1, e0) HAND(e2, e1) HAND(e3, e2) HAND(e4, e3)
N void again(int x, int y) {
  if (sink2)
    again(x, y);
  e4(x, y);
  sink = 3;
}
N void calls_again(int x, int y) { again(x, y); sink = 2; }
void _start(void) { d9(1, 2); calls_again(3, 4); }
