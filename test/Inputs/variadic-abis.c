// Variadic functions built with -mno-sse (no vector saves, no al test)
// and on Apple arm64 (variadic arguments on the stack): see
// summary-variadic-abis.test.
#include <stdarg.h>
#include <stddef.h>
int vsnprintf(char *, size_t, const char *, va_list);
char g_buf[256];
__attribute__((noinline)) void log_msg(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(g_buf, sizeof g_buf, fmt, ap);
  va_end(ap);
}
__attribute__((noinline)) int sum_ints(int n, ...) {
  va_list ap; va_start(ap, n); int s = 0;
  for (int i = 0; i < n; i++) s += va_arg(ap, int);
  va_end(ap); return s;
}
__attribute__((noinline)) void report(int a, int b) { log_msg("%d %d", a, b); }
__attribute__((noinline)) int add3(void) { return sum_ints(3, 10, 20, 30); }
#ifdef __APPLE__
int printf(const char *, ...);
__attribute__((noinline)) int show(int a, long b) { return printf("%d %ld\n", a, b) + 1; }
#endif
