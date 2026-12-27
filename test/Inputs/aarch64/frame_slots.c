// Inputs for the readable-frame test (our own code): what is left of the C
// view's own stack after optimization is cut to size and its slots named.
#include <stdint.h>

// Unknown to the lifter: what it does with the buffer stays a call.
__attribute__((noinline)) void fill(void *p, uint64_t n) {
  __asm__ volatile("" : : "r"(p), "r"(n) : "memory");
  *(volatile char *)p = (char)n;
}

uint64_t one_buffer(uint64_t n) {
  char buf[64];
  fill(buf, n);
  return (unsigned char)buf[3];
}

// Neighbours: writing past the lower one reaches the upper one, so they stay
// parts of one frame.
uint64_t two_buffers(uint64_t n) {
  char a[32], b[48];
  fill(a, n);
  fill(b, n);
  return (unsigned char)a[3] + (unsigned char)b[5];
}

// The buffer is written before anything else happens: the first instruction
// behind the frame is one the renaming replaces.
uint64_t written_first(uint64_t n) {
  char a[32], b[48];
  a[3] = (char)n;
  b[7] = (char)(n >> 8);
  fill(a, n);
  fill(b, n);
  return (unsigned char)a[3] + (unsigned char)b[7];
}

// A short string's `data == inline buffer` check: the address is compared.
__attribute__((noinline)) char *grow(char *p) {
  __asm__ volatile("" : "+r"(p) : : "memory");
  return p;
}
uint64_t compared(uint64_t n) {
  char buf[32];
  char *p = grow(buf);
  return p == buf ? n : (unsigned char)*p;
}

// A buffer or another pointer, one address in the frame.
uint64_t merged(uint64_t n, char *heap) {
  char buf[32];
  fill(buf, n);
  char *p = n < 32 ? buf : heap;
  fill(p, n);
  return (unsigned char)p[2];
}

// A pointer that walks the buffer: no single offset.
uint64_t walked(uint64_t n) {
  char buf[64];
  fill(buf, n);
  uint64_t sum = 0;
  for (char *p = buf; *p; ++p)
    sum = sum * 31 + (unsigned char)*p;
  return sum;
}

// The index decides what is read: nothing bounds it, the frame stays whole.
uint64_t variable_index(uint64_t i) {
  unsigned char t[64];
  fill(t, 64);
  return t[i];
}

// Only constant slots, no address handed out: no stack left at all.
uint64_t no_frame(uint64_t a) {
  volatile uint64_t b[4];
  b[0] = a;
  b[3] = a + 3;
  return b[0] + b[3];
}
