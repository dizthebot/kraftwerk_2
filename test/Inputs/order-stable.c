// Arguments handed on untouched: what l2 takes shows only in l3. A lift of
// `top` looks at l1 and l2 but not at l3, a lift of `l1` looks at l2 and l3.
volatile int sink, sink2;
__attribute__((noinline)) void l3(int a, int b) { sink = a; sink2 = b; }
__attribute__((noinline)) void l2(int a, int b) { l3(a, b); sink2 = 7; }
__attribute__((noinline)) void l1(int a, int b) { l2(a, b); sink = 8; }
__attribute__((noinline)) void top(int a, int b) { l1(a, b); sink = 4; }
void _start(void) { top(1, 2); }
