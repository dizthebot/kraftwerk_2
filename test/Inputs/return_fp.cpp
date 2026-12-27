// Floating-point results and structs in several registers (return-fp.test):
// xmm0:xmm1 / v0-v3 / fa0:fa1, a struct of an integer and a double in a
// register of each kind, and doubles next to leftovers in rax / x0 / a0.
typedef unsigned long u64;
struct DD { double x, y; }; struct FF { float x, y; }; struct DL { double d; long n; }; struct LD { long n; double d; }; struct LL { long a, b; };
extern "C" {
double opaque(double); long iopaque(long); void eat(double, double); DD ext_dd(long); LD ext_ld(long); void use2(long);
extern long G;
__attribute__((noinline)) DD polar(double r, double a) { return {r * a, r - a}; }
__attribute__((noinline)) FF fpair(float r, float a) { return {r * a, r - a}; }
__attribute__((noinline)) DD load2(const DD *p) { return p[1]; }
__attribute__((noinline)) LD parse(const char *s) { long n = 0; double d = 0; while (s[n]) d = d * 10 + s[n++]; return {n, d}; }
__attribute__((noinline)) DL dl(long a, double b) { return {b * 2, a + 1}; }
__attribute__((noinline)) LL ll(long a, long b) { return {a * b, a - b}; }
double use_dd(double r) { DD p = polar(r, 3); return p.x + p.y; }
double use_ld(const char *s) { LD p = parse(s); G = p.n; return p.d; }
double use_ext(long a) { DD p = ext_dd(a); return p.x * p.y; }
long use_ext_ld(long a) { LD p = ext_ld(a); return p.n + (long)p.d; }
double scratch(long n) { return (double)(n * 3 + G) * 0.5; }
double loaded(const DD *p) { return p->y; }
double leftover(long a) { G = iopaque(a); return 2.5; }
double viaint(u64 b) { u64 m = b & 0x7fffffffffffffff; double d; __builtin_memcpy(&d, &m, 8); return d; }
DD forward(double r) { return polar(r, 2); }
long use_ll(long a) { LL r = ll(a, 5); return r.a ^ r.b; }
double sum(const double *p, long n) { double s = 0; for (long i = 0; i < n; ++i) s += p[i]; return s; }
long only_int(const double *p) { return (long)(p[0] * 3); }
void nothing(double *p) { *p *= 2; }
// Converted from a double, copied from another register at the end (x86).
float narrowed(long a) { float f = (float)opaque(a); if (f > 3) f *= 0.5f; iopaque(a); return f; }
// An integer result; xmm0 is written on one way only.
long one_way(long a, double *p) { if (a > 3) { *p = opaque(a) * 2; return a + 1; } return a * 7; }
}
