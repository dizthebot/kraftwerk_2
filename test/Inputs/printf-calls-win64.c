// Win64: calls to printf (by position, floats in their xmm register) and
// arguments by position; see variadic-imports.test.
int printf(const char *, ...);
__declspec(noinline) int show(int a, double d) { return printf("%d: %.2f\n", a, d); }
__declspec(noinline) int many(int a, int b, int c, int d) { return printf("%d %d %d %d\n", a, b, c, d); }
__declspec(noinline) int plain(void) { return printf("hello\n"); }
__declspec(noinline) int via(const char *f, int x) { return printf(f, x) + 1; }
int mainCRTStartup(void) { return show(1, 2.5) + many(1, 2, 3, 4) + plain() + via("%d", 3); }
int _fltused = 0;
