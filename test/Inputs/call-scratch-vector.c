// xmm0 used to clear or copy a structure is no argument of the next call
// through a pointer; 0.0 and a double from memory are.
#define N __attribute__((noinline))
struct big { long a, b, c, d; };
struct big one, two;
double number;
void (*volatile hook)(long);
void (*volatile number_hook)(long, double);
N void clear(long x) { one = (struct big){0}; __asm__ volatile("" ::: "memory"); hook(x); one.a = 1; }
N void copy(long x) { one = two; __asm__ volatile("" ::: "memory"); hook(x); one.a = 1; }
N void zero(long x) { number_hook(x, 0.0); one.a = 1; }
N void loaded(long x) { number_hook(x, number); one.a = 1; }
void _start(void) { clear(1); copy(2); zero(3); loaded(4); }
