// Input for the one-shot typed-lift test (our own code). A single struct-field
// load, so applying a prototype that types the pointer parameter names the
// field in the pseudo C.
#include <stdint.h>

struct thing {
  uint64_t a, b, c, d, e, f;
};

uint64_t pick(struct thing *t) {
  __asm__ volatile("" : "+r"(t));
  return t->f;
}
