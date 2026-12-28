// `report` takes three arguments and more by va_arg. It hands three on to
// `level1`; the other calls of `level1` happen to set a fourth register, which
// `report` only saves for va_arg.
#include <stdarg.h>
#define N __attribute__((noinline))
volatile long sink;
N void level1(long a, long b, long c) { sink = a; sink = b; sink = c; }
N void print(va_list *ap) { sink = va_arg(*ap, long); sink = va_arg(*ap, long); }
N void report(long a, long b, long c, ...) {
  va_list ap;
  level1(a, b, c);
  va_start(ap, c);
  print(&ap);
  va_end(ap);
}
#define HAND(f, g) N void f(long a, long b, long c) { g(a, b, c); sink = 1; }
HAND(mid, report)
N void outer(long a, long b, long c) { mid(a, b, c); sink = 2; }
#define SITE(f, k) N void f(void) { __asm__ volatile("mov $" #k ", %%edi; mov $2, %%esi; mov $3, %%edx; mov $4, %%ecx; call level1" ::: "rdi", "rsi", "rdx", "rcx", "rax", "r8", "r9", "r10", "r11", "memory", "cc"); }
SITE(s1, 1) SITE(s2, 2)
void _start(void) { outer(1, 2, 3); s1(); s2(); }
