// Tail calls of imports nothing is known about (tail-args.test).
extern long sink(void *, long);
extern void other(long);
extern long next(long);

long after_call(long a, long n) {
  other(a);
  return sink((void *)n, 7);
}
long merged(char *p, long n) {
  if (n > 3)
    other(n);
  return sink(p, n + 1);
}
long looped(long a, long n) {
  do {
    a = next(a);
  } while (--n);
  return sink((void *)a, 3);
}
long pointer(long (**t)(long, long), long n) {
  other(n);
  return t[1](n, 4);
}
extern long fsink(double, long);
long with_double(double d, long n) { return fsink(d + n, n * 2); }

// Handed on as they came in: the other calls of the callee tell how many
// arguments it takes. Nothing tells for lonely().
extern long pair_sink(void *, long);
extern long lonely(long);
long pair_a(char *p) { return pair_sink(p + 1, 2) + 1; }
long pair_b(char *p, long n) { return pair_sink(p + n, n * 2) + 1; }
long passed_on(void *p, long n) { return pair_sink(p, n); }
long passed_lonely(long a) { return lonely(a); }
