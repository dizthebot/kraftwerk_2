// A loop variable set only by copies (t1 = 0; t1 = ret;): its key comes
// from the variable it copies, not from where the copy lines happen to be.
int step(int);
__attribute__((noinline)) int walk(int n) {
  int cur = 0, prev = 0;
  for (int i = 0; i < n; i++) {
    int nx = step(cur);
    prev = cur;
    cur = nx;
  }
  return prev - cur;
}
