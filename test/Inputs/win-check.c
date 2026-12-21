// Functions for the difftest's Windows mode (test/Lift/difftest-windows.test);
// a PE through make-pe-from-elf.py --imports.
#define MS __attribute__((ms_abi))
typedef unsigned long long u64;
enum { LocalAlloc, TlsAlloc, CreateNamedPipeA, ExitProcess, NIMPORTS };
void *__kraftwerk_iat[NIMPORTS + 1] = {0};
typedef MS u64 (*fn1)(u64);
typedef MS u64 (*fn0)(void);
typedef MS u64 (*fn2)(u64, u64);
typedef MS u64 (*fn7)(const char *, unsigned, unsigned, void *, unsigned,
                      unsigned, void *);

// At a fixed address, where the snapshot is taken.
__attribute__((section(".entry"))) MS void start(void) {}

// Two allocations: both runs must get the same addresses.
MS u64 *make(u64 a) {
  u64 *p = (u64 *)((fn2)__kraftwerk_iat[LocalAlloc])(0x40, 32);
  u64 *q = (u64 *)((fn2)__kraftwerk_iat[LocalAlloc])(0x40, 16);
  p[1] = a;
  p[2] = ((fn0)__kraftwerk_iat[TlsAlloc])();
  q[0] = (u64)p;
  return q;
}

// Crashes unless the argument is a pointer to pointers.
MS u64 deref(u64 **p) { return *p[0] + *p[3]; }

// Ends in an API the environment does not have.
MS u64 open(u64 access) {
  char name[6] = {'a', '.', 't', 'x', 't', 0};
  return ((fn7)__kraftwerk_iat[CreateNamedPipeA])(name, (unsigned)access, 1,
                                                  0, 3, 0x80, 0);
}

MS void leave(u64 code) {
  ((fn1)__kraftwerk_iat[ExitProcess])(code * 3);
  __builtin_trap();
}
