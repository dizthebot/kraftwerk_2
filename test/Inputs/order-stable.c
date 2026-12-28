// A call graph where a shared helper is reached at different call-graph
// depths depending on which function is lifted first: lifting `g` sees `h`
// both directly (g->h) and one level down (g->f->h), and sees `h`'s own
// callee `deep` only beyond the two-level window, so a careless summary cache
// could freeze `h` with `deep` unknown. Lifting `h` on its own sees `deep`
// directly. The point of the test is that `g`'s C is the same either way:
// the summary a prior lift stored must not change a later lift's output.
__attribute__((noinline)) int deep(int a, int b) { return a * b - a - b; }
__attribute__((noinline)) int h(int a, int b, int c) {
  return deep(a, b) + deep(b, c) + c;
}
__attribute__((noinline)) int f(int x) { return h(x, x + 1, x + 2) + 7; }
__attribute__((noinline)) int g(int x) { return h(x * 2, x * 3, x * 4) + f(x); }
int _start(void) { return g(3); }
