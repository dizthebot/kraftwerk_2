// object-flow.test: classes of the objects fields point to and functions
// return; and where the code must not be taken to tell one.
#define SHOWN extern "C" __attribute__((visibility("default")))
#define OWN __attribute__((noinline))
typedef decltype(sizeof 0) size_t;
void *operator new(size_t);
void operator delete(void *, size_t) noexcept;
extern "C" void use(void *);
extern "C" void *anything(long);

struct Stream {
  virtual long read(char *, long);
  virtual void close();
  long at;
};
struct File : Stream {
  File();
  long read(char *, long) override;
  long total;
};
struct Gz : File {
  Gz();
  long read(char *, long) override;
};
struct Other {
  virtual long work(long);
  long n;
};
struct Text { // returned by value through memory
  long a, b, c;
};

struct Reader {
  Reader(long n);
  virtual long run(char *);
  virtual Stream *stream();
  long both(char *);
  long unknown(char *);
  long clash(char *);
  Text text() const;
  Stream *get() const;
  void reset(long);
  Reader *next;   // 0x8: from the constructor's caller, not known
  Stream *in;     // 0x10: a File, or null
  Stream *either; // 0x18: a File or a Gz
  Stream *given;  // 0x20: from a function nothing is known of
  void *mixed;    // 0x28: a File or an Other
};

long Stream::read(char *b, long n) { return b[n]; }
void Stream::close() { at = 0; }
OWN File::File() { total = 1; }
long File::read(char *b, long n) { return total + b[n]; }
OWN Gz::Gz() { total = 2; }
long Gz::read(char *b, long n) { return total - b[n]; }
long Other::work(long k) { return n + k; }

OWN Stream *open_file() { return new File; }
OWN Stream *open_any(long k) {
  if (k > 4)
    return new Gz;
  return k < 0 ? 0 : new File;
}
OWN Stream *open_unknown(long k) { return k ? (Stream *)anything(k) : new File; }

OWN Reader::Reader(long n) {
  next = 0;
  in = 0;
  either = open_any(n);
  given = 0;
  mixed = new File;
}
OWN void Reader::reset(long n) {
  in = open_file();
  if (n) {
    given = (Stream *)anything(n);
    mixed = new Other;
  }
}
OWN Stream *Reader::get() const { return in; }
Stream *Reader::stream() { return either; }
long Reader::run(char *b) { return in->read(b, 3) + 1; }
OWN long Reader::both(char *b) { return either->read(b, 4) + 1; }
OWN long Reader::unknown(char *b) { return given->read(b, 5) + 1; }
OWN long Reader::clash(char *b) { return ((Stream *)mixed)->read(b, 6) + 1; }
OWN Text Reader::text() const { return {(long)in, 2, 3}; }

SHOWN long from_call(char *b) { return open_file()->read(b, 7) + 1; }
SHOWN long from_any(long k, char *b) { return open_any(k)->read(b, 8) + 1; }
SHOWN long from_unknown(long k, char *b) { return open_unknown(k)->read(b, 9) + 1; }
long from_getter(Reader *r, char *b) { return r->get()->read(b, 10) + 1; }
long from_virtual(Reader *r, char *b) { return r->stream()->read(b, 11) + 1; }
long from_chain(Reader *r, char *b) { return r->in->read(b, 12) + r->either->read(b, 13); }
SHOWN void unused() { open_file(); use(0); }
SHOWN long keep(long n, char *b) {
  Reader *r = new Reader(n);
  use(r);
  r->reset(n);
  Text t = r->text();
  use(&t);
  return r->run(b) + r->both(b) + r->unknown(b) + r->clash(b) + from_getter(r, b) +
         from_virtual(r, b) + from_chain(r, b);
}
