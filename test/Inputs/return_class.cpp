// Methods and functions that return a class through memory; the Itanium names
// do not tell (return-class.test).
#define SHOWN __attribute__((visibility("default")))
#define OWN __attribute__((noinline))
extern "C" void use(void *);
struct Text { long a, b, c; };
struct Pair { long a, b; };
struct Name {
  Name(const Name &);
  ~Name();
  char *p;
};
struct Doc {
  Text text() const;
  Text scaled(long k, double by) const;
  Text pass(long k) const;
  Text maybe(long k) const;
  Name name() const;
  Doc &add(long k);
  Doc &both(Pair p);
  Doc &self();
  long n, m;
  Name title;
};
struct Far { // another module's
  Text text(long k) const;
  Far &chain(long k);
  long v;
};
SHOWN OWN Text Doc::text() const { return {n, 2, m}; }
SHOWN OWN Text Doc::scaled(long k, double by) const { return {n * k, long(m * by), k}; }
SHOWN OWN Text Doc::pass(long k) const { return scaled(k, 2.0); }
SHOWN OWN Text Doc::maybe(long k) const { if (k > n) return {k, k, k}; return text(); }
SHOWN OWN Name Doc::name() const { return title; }
SHOWN OWN Doc &Doc::add(long k) { n += k; return *this; }
SHOWN OWN Doc &Doc::both(Pair p) { n = p.a; m = p.b; return *this; }
SHOWN OWN Doc &Doc::self() { n = 0; return *this; }
SHOWN OWN Text make(long k, long j) { return {k, j, 5}; }
extern "C" SHOWN long calls(Doc *d, long k) {
  Text t = d->text(), u = make(k, 7), v = d->maybe(k);
  Name x = d->name();
  use(&x);
  return t.a + u.b + v.c + d->add(k).self().n;
}
extern "C" SHOWN long far(Far *f, long k) {
  Text t = f->text(k);
  return t.a + t.c + f->chain(k).v;
}
