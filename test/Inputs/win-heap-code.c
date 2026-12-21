// Code the loader puts in memory it allocates executable
// (test/Lift/loader-heap-code.test); a PE through make-pe-from-elf.py.
#define MS __attribute__((ms_abi))
typedef unsigned long long u64;
enum { VirtualAlloc, ExitProcess, NIMPORTS };
void *__kraftwerk_iat[NIMPORTS + 1] = {0};
typedef MS void *(*valloc)(void *, u64, unsigned, unsigned);
typedef MS u64 (*fn2)(u64, u64);
#ifndef PROT
#define PROT 0x40 // PAGE_EXECUTE_READWRITE
#endif

fn2 code;

// Where the snapshot is taken, once the code is in place.
__attribute__((section(".ready"), noinline)) MS void ready(void) {
  __asm__ volatile("" ::: "memory");
}

__attribute__((section(".entry"))) MS void start(void) {
  volatile unsigned char *p = ((valloc)__kraftwerk_iat[VirtualAlloc])(
      0, 4096, 0x3000 /* MEM_COMMIT | MEM_RESERVE */,
      PROT);
  // lea rax, [rcx + rdx]; ret
  p[0] = 0x48;
  p[1] = 0x8d;
  p[2] = 0x04;
  p[3] = 0x11;
  p[4] = 0xc3;
  code = (fn2)p;
  ready();
  ((MS void (*)(unsigned))__kraftwerk_iat[ExitProcess])(0);
}

MS u64 use(u64 a, u64 b) { return code(a, b) * 3; }
