// Loop variables set only by copies (t1 = 0; t1 = ret; and a parameter, then
// what a call returns): their keys come from the variable they copy, not from
// where the copy lines happen to be.
long step(long);
long keep(long);
__attribute__((noinline)) long walk(long n, long start) {
  long cur = 0, saved = start;
  for (long i = 0; i < n; i++) {
    cur = step(cur);
    saved = keep(saved);
  }
  return saved - cur;
}
