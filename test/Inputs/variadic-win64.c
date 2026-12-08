// Win64 variadic functions (homed registers, va_list into the home area):
// see summary-variadic-abis.test.
typedef char *va_list;
#define va_start(ap, v) __builtin_va_start(ap, v)
#define va_end(ap) __builtin_va_end(ap)
int vsnprintf(char *, unsigned long long, const char *, va_list);
char g_buf[256];
__declspec(noinline) void log_msg(const char *fmt, ...) {
  va_list ap; va_start(ap, fmt);
  vsnprintf(g_buf, sizeof g_buf, fmt, ap);
  va_end(ap);
}
__declspec(noinline) int sum2(int n, int m, ...) {
  va_list ap; va_start(ap, m); int s = m;
  for (int i = 0; i < n; i++) s += __builtin_va_arg(ap, int);
  va_end(ap); return s;
}
__declspec(noinline) void report(int a, int b) { log_msg("%d %d", a, b); }
int mainCRTStartup(void) { report(1, 2); return sum2(2, 3, 4, 5); }
