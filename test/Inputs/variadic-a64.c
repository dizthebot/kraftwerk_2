// Variadic functions on AArch64 (the va_list's two save areas) and their
// callers: see summary-variadic-a64.test.
#include <stdarg.h>
#include <stddef.h>
int vsnprintf(char *, size_t, const char *, va_list);
int printf(const char *, ...);
int snprintf(char *, size_t, const char *, ...);
char g_buf[256];
struct big { long a[8]; } g_big, g_src;
__attribute__((noinline)) void log_value(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt); vsnprintf(g_buf, sizeof g_buf, fmt, ap); va_end(ap);
}
__attribute__((noinline)) void log_level(int level, const char *fmt, ...) {
  if (level > 3) return;
  va_list ap; va_start(ap, fmt); vsnprintf(g_buf, sizeof g_buf, fmt, ap); va_end(ap);
}
__attribute__((noinline)) int sum_ints(int n, ...) {
  va_list ap; va_start(ap, n); int s = 0;
  for (int i = 0; i < n; i++) s += va_arg(ap, int);
  va_end(ap); return s;
}
#ifndef NO_FP
__attribute__((noinline)) double sum_mixed(double first, int n, ...) {
  va_list ap; va_start(ap, n); double s = first;
  for (int i = 0; i < n; i++) s += va_arg(ap, double);
  va_end(ap); return s;
}
__attribute__((noinline)) int report(double x, int n) { log_value("%f %d", x, n); return 1; }
#endif
__attribute__((noinline)) int copies(int n) { g_big = g_src; log_value("%d", n); return 1; }
__attribute__((noinline)) int copies_nofmt(const char *f, int n) { g_big = g_src; log_value(f, n); return 1; }
__attribute__((noinline)) int add3(void) { return sum_ints(3, 10, 20, 30) + 1; }
#ifndef NO_FP
__attribute__((noinline)) double mix(double *p) { return sum_mixed(p[0], 2, p[1], p[2]) + 1; }
__attribute__((noinline)) int show(int a, double b) { return printf("%d: %.2f\n", a, b) + 1; }
__attribute__((noinline)) int many(int *p) { return printf("%d %d %d %d %d %d %d %d %f\n", p[0],p[1],p[2],p[3],p[4],p[5],p[6],p[7], 2.5)+1; }
#endif
__attribute__((noinline)) int plain(void) { return printf("hello 100%%\n") + 1; }
__attribute__((noinline)) int via(const char *f) { return printf(f) + 1; }
// A tail jump into a variadic function: its save areas are not show_level's.
__attribute__((noinline)) void show_level(int n) { log_level(2, "%d", n); }
// The vector registers zero the structure: no arguments of `hook`.
int (*hook)(int);
__attribute__((noinline)) int clear(int n, int c) {
  if (c)
    g_big = (struct big){{0}};
  return hook(n) + 1;
}
// A double is one.
#ifndef NO_FP
double (*scale)(double);
__attribute__((noinline)) double scaled(double *p) { return scale(p[1]) + 1; }
#endif
// The stack protector's failure function takes nothing.
#ifndef NO_FP
__attribute__((noinline)) int guarded(int n, double *p) {
  char buf[32];
  g_big = (struct big){{0}};
  return snprintf(buf, sizeof buf, "%g", p[0]) + buf[n];
}
#endif
