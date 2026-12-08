// Arguments passed on in the registers they came in (nothing moves them):
// for an unknown callee they count only when the function's prototype
// declares them (applied, debug info); leftovers look the same.
int (*gp)(int, int);
__attribute__((noinline)) int via_ptr(int a, int b) { return gp(a, b) + 1; }
