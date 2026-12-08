// Calls to variadic imports (printf, sscanf): the extra arguments a constant
// format asks for; see variadic-imports.test.
int printf(const char *, ...);
int sscanf(const char *, const char *, ...);
__attribute__((noinline)) int via_import(const char *fmt, int x) { return printf(fmt, x) + 1; }
__attribute__((noinline)) int show(int a, double d) { return printf("%d: %.2f\n", a, d); }
__attribute__((noinline)) int many(int a, int b, int c, int d, int e, int f, int g) {
  return printf("%d %d %d %d %d %d %d\n", a, b, c, d, e, f, g);
}
__attribute__((noinline)) int parse(const char *s, int *x, char *w) { return sscanf(s, "%d %15s", x, w); }
__attribute__((noinline)) int plain(void) { return printf("hello 100%%\n"); }
