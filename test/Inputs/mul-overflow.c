void fill(char *);
// The overflow of the product: (i128)a * b + 2^63 < 2^64. The buffer makes the
// printer look for stack addresses in such sums.
long checked_mul(long a, long b) {
  char buf[24];
  long r;
  fill(buf);
  if (__builtin_mul_overflow(a, b, &r))
    return buf[3];
  return r + buf[1];
}
