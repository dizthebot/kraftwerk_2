// The first temporary is an MBA form of x*y: lifted with mba it folds into
// the next expression and the printer's tN numbering shifts by one.
unsigned long g2;
unsigned long shift2(unsigned long x, unsigned long y, unsigned long *p) {
  unsigned long a = (x & y) * (x | y) + (x & ~y) * (y & ~x);
  unsigned long b = p[0] * 7 + p[1] + a;
  g2 = b ^ 5;
  return b * 3 + p[2];
}
