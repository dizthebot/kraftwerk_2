// object-fields.test: calls of virtual functions with a declared prototype
// whose code seems to take more; an object inside another one; fields debug
// info names.
#define SHOWN extern "C" __attribute__((visibility("default")))
extern "C" void use(void *);

struct Sink {
  virtual long put(int c);
  virtual long flush();
  long run(int c);
  long (*hook)(Sink *);
  long count;
};
// Leaves through a pointer: what that takes is not known.
long Sink::put(int c) { count += c; return hook(this); }
long Sink::flush() { return hook(this) + 1; }
__attribute__((noinline)) long Sink::run(int c) {
  long n = count * 3 + c, k = n ^ 5;
  use(this);
  return put(c) + n + k;
}
struct Loud : Sink {
  long put(int c) override;
};
long Loud::put(int c) { count -= c; return hook(this); }

struct Name {
  virtual long name(long);
  long len;
};
struct Both : Sink, Name {
  long name(long) override;
  long sum(long);
};
long Name::name(long n) { return len + n; }
long Both::name(long n) { return len - n; }
__attribute__((noinline)) long Both::sum(long n) {
  Name *m = this;
  use(m);
  return m->name(n) + m->len;
}
SHOWN long make(long n) {
  Loud l;
  Both b;
  l.hook = 0;
  l.count = n;
  b.len = n;
  use(&l);
  use(&b);
  return l.run(3) + b.sum(n);
}
