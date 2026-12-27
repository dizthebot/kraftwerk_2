// Inputs for the lift-annotation / ergonomics regression test (our own code,
// no third-party material). Exercises the with_asm annotated IR view, the
// struct-offset and resolved-global hints, the rewritten source triple, the
// machine-readable stats footer and the info tool.
#include <stdint.h>

// f sits at byte offset 0x28 (sixth 64-bit field).
struct thing {
  uint64_t a, b, c, d, e, f;
};

uint64_t gtable[8] = {1, 2, 3, 4, 5, 6, 7, 8};

// A single struct-field load: base (x0) + 0x28.
uint64_t pick(struct thing *t) {
  __asm__ volatile("" : "+r"(t));
  return t->f;
}

// A load from a resolved global at gtable + 0x10 (gtable[2]).
uint64_t gread(uint64_t i) {
  __asm__ volatile("" ::: "memory");
  return gtable[2] + i;
}
