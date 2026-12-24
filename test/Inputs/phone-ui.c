// Input of test/Service/phone-ui.test: branches for the graph, a call, and
// a loop, so the pseudo C has a local variable.
__attribute__((noinline)) int mix(int a, int b) { return a * 31 + (b ^ 0x55); }
__attribute__((noinline)) int sum(const int *p, int n) {
  int s = 0;
  for (int i = 0; i < n; ++i)
    s = p[i] > 9 ? mix(s, p[i]) : s - p[i];
  return s;
}
static volatile int data[4] = {1, 20, 3, 40};
void _start(void) {
  data[0] = sum((const int *)data, 4);
  for (;;) {}
}
