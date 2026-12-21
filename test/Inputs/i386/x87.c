// x87 code (built with -mno-sse): float results in st0, conversions with
// the control word idiom, comparisons, long double.
double dadd(double a, double b) { return a + b * 2.0; }
float fmix(float a, int i) { return a * i - 1.5f; }
int toint(double d) { return (int)d; }
long long tol(double d) { return (long long)d; }
int less(double a, double b) { return a < b; }
long double ld(long double a, long double b) { return a / b + a; }
double dsel(double a, double b) { return a > b ? a - b : b * a; }
double dabs(double a) { return __builtin_fabs(a) + __builtin_sqrt(a * a); }
double conv(float f, short s) { return f + s; }
// fxsave / fxrstor: st(0) read back from the save area, then restored after
// a pop. Only that slot of the area is read: the header has fields (TOP, the
// tag word, the last opcode and operand addresses) that are not modelled.
char fxarea[512] __attribute__((aligned(16), used));
__attribute__((no_stack_protector)) double fxsv(double a, double b) {
  double r;
  __asm__ volatile("fldl %1\n\t"
                   "fxsave fxarea\n\t"
                   "fldt fxarea+32\n\t"
                   "faddp\n\t"
                   "fxsave fxarea\n\t"
                   "fstp %%st(0)\n\t"
                   "fxrstor fxarea\n\t"
                   "fldl %2\n\t"
                   "fmulp"
                   : "=t"(r)
                   : "m"(a), "m"(b)
                   : "memory");
  return r;
}
