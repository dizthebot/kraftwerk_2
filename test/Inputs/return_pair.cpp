// Results in two registers (rax:rdx, x0:x1): a pointer and a length, an
// optional, a 128-bit product; and functions that only leave something in
// the second register.
typedef unsigned long u64;
struct Text { const char *p; u64 n; };
struct Maybe { long value; bool has; };

extern "C" {
Text ext_text(long);
void sink(const char *, u64);
long opaque(long);
__attribute__((noreturn)) void verbose_abort(const char *);

// Both halves loaded.
__attribute__((noinline)) Text field(const Text *t) { return t[1]; }
// The length is only computed for the result.
__attribute__((noinline)) Text from_c(const char *s) {
  u64 n = 0;
  if (s)
    while (s[n])
      ++n;
  return {s, n};
}
__attribute__((noinline)) Maybe find(const long *a, long n, long key) {
  for (long i = 0; i < n; ++i)
    if (a[i] == key)
      return {i, true};
  return {0, false};
}
__attribute__((noinline)) unsigned __int128 widen(u64 a, u64 b) {
  return ((unsigned __int128)(a ^ b) << 64) | (a + b);
}
// Uses both halves of what a function returns: one here, one elsewhere.
long use_local(const Text *t) {
  Text r = field(t);
  return r.p[r.n - 1];
}
long use_extern(long a) {
  Text r = ext_text(a);
  return r.p[r.n - 1];
}
// Hands on what a function returns.
Text forward(const Text *t) { return field(t + 1); }
void pass_on(long a) {
  Text r = ext_text(a);
  sink(r.p, r.n);
}
// One register: the remainder and the high product are side effects.
u64 divide(u64 a, u64 b) { return a / b; }
u64 tenth(u64 a) { return a / 10; }
long one_result(long a) { return opaque(a) + 1; }
long first_only(const Text *t) { return (long)field(t).p; }
}

// A template's mangling names the result's class, not its size.
template <class T> struct Range { T *first, *last; };
template <class T> __attribute__((noinline)) Range<T> middle(T *p, u64 n) {
  return {p + 1, p + n - 1};
}
template Range<long> middle<long>(long *, u64);

// The image's own copy of a throw helper never returns: what follows the
// call is another function.
namespace std {
__attribute__((noreturn, noinline, visibility("hidden"))) void __throw_length_error(const char *s) {
  verbose_abort(s);
}
}
extern "C" {
__attribute__((noreturn, section(".text.throws"))) void too_long() { std::__throw_length_error("long"); }
__attribute__((section(".text.throws"))) void after_it() { opaque(0x7777); }

// With a stack protector (the test asks for one): its failure path reads no register.
Text guarded(long a) {
  char buf[32];
  sink(buf, a);
  return {(const char *)a + 1, (u64)(a * 3)};
}
}

// The second register is an argument of the system call.
extern "C" long __attribute__((naked)) raw_call(long) {
#ifdef __x86_64__
  asm("mov $1, %eax\n mov $129, %edx\n syscall\n ret");
#else
  asm("mov x8, #64\n mov x1, #129\n svc #0\n ret");
#endif
}
