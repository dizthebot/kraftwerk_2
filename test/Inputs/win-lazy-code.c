// For the tests loader-calls.test: code that is made when it is first needed, a piece
// for each way through, and a check of a text.
// A PE through make-pe-from-elf.py.
#define MS __attribute__((ms_abi))
#define NOINLINE __attribute__((noinline)) MS
typedef unsigned long long u64;
enum { VirtualAlloc, ExitProcess, NIMPORTS };
void *__kraftwerk_iat[NIMPORTS + 1] = {0};

typedef MS u64 (*fn)(u64);
fn made[2];
unsigned char *arena;
u64 sum;

// mov rax, rcx; add/xor rax, imm8; ret
NOINLINE fn make(int which) {
  static const unsigned char add[] = {0x48, 0x89, 0xc8, 0x48, 0x83, 0xc0, 5, 0xc3};
  static const unsigned char flip[] = {0x48, 0x89, 0xc8, 0x48, 0x83, 0xf0, 9, 0xc3};
  unsigned char *to = arena;
  arena += 16;
  for (int i = 0; i < 8; ++i)
    to[i] = which ? flip[i] : add[i];
  return made[which] = (fn)to;
}

NOINLINE u64 use(u64 x) {
  int which = x > 100;
  fn f = made[which];
  if (!f)
    f = make(which);
  return f(x);
}

// Arguments: a text, numbers, one on the stack.
NOINLINE u64 add(const char *s, u64 a, u64 b, u64 c, u64 d) {
  u64 n = 0;
  while (s[n])
    ++n;
  return sum = n * 1000 + a + b + c + d;
}

NOINLINE u64 last_sum(void) { return sum; }

NOINLINE void hang(void) {
  for (;;)
    ;
}

// Long for the devirtualizer, which goes along every round.
NOINLINE u64 long_loop(void) {
  volatile u64 n = 0;
  for (u64 i = 0; i != 0x40000000; ++i)
    n = n * 5 + i;
  return n;
}

// Returns for one text only.
NOINLINE int is_key(const char *s) {
  if (s[0] != 'k' || s[1] != 'e' || s[2] != 'y' || s[3])
    hang();
  return s[1] * 3;
}

__attribute__((section(".ready"), noinline)) MS void ready(void) {
  ((MS void (*)(unsigned))__kraftwerk_iat[ExitProcess])(
      (unsigned)use(7) + is_key("key") + (unsigned)add("", 0, 0, 0, 0) + (unsigned)last_sum() +
      (unsigned)long_loop());
  hang();
}

__attribute__((section(".entry"))) MS void start(void) {
  arena = ((MS void *(*)(void *, u64, unsigned, unsigned))
               __kraftwerk_iat[VirtualAlloc])(0, 4096, 0x3000, 0x40);
  ready();
}
