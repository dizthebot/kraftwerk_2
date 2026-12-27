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
