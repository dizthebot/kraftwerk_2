// Virtual calls on objects whose class is known (objects.test): from declared
// types, constructors, vftable stores, new objects; and what must stay a call
// through a pointer.
#define SHOWN extern "C" __attribute__((visibility("default")))
typedef decltype(sizeof 0) size_t;
void operator delete(void *, size_t) noexcept;

struct Stream {
  virtual ~Stream();
  virtual long read(char *, long);
  virtual void close();
  virtual double pos() const;
  int fd;
  long at;
};
struct File : Stream {
  File(int);
  ~File() override;
  long read(char *, long) override;
  double pos() const override;
  long copy(char *b);
  long size() const;
  static long probe(Stream *s);
  long total;
};
struct Gz final : File {
  Gz();
  long read(char *, long) override;
  int level;
};
// A pure virtual method; a second base.
struct Shape {
  virtual long area(long) = 0;
  virtual long sides();
  long w;
};
struct Tag {
  virtual long tag(long);
  long id;
};
struct Box : Shape, Tag {
  Box();
  long area(long) override;
  long tag(long) override;
};
struct Cube : Box {
  Cube();
  long area(long) override;
};

extern "C" void use(void *);
Stream::~Stream() { close(); }
long Stream::read(char *, long) { return 0; }
void Stream::close() { fd = -1; }
double Stream::pos() const { return at; }
File::File(int f) { fd = f; total = 7; at = 0; }
File::~File() { close(); }
long File::read(char *b, long n) { at += n; return n + b[0]; }
double File::pos() const { return at * 0.5; }
__attribute__((noinline)) long File::copy(char *b) {
  long n = read(b, size());
  if (n > 4)
    close();
  return n;
}
long File::size() const { return total; }
long File::probe(Stream *s) { return s->read(0, 1) + 1; }
Gz::Gz() : File(3) { level = 9; }
long Gz::read(char *b, long n) { return File::read(b, n / level); }
long Shape::sides() { return 4; }
long Tag::tag(long n) { return id + n; }
Box::Box() { w = 2; }
long Box::area(long n) { return w * n; }
long Box::tag(long n) { return id - n; }
Cube::Cube() { id = 3; }
long Cube::area(long n) { return w * w * n; }

long total_area(Shape *s, long n) { return s->area(n) + s->sides(); }
long box_tag(Box *b, long n) { return b->tag(n) + 1; }
long tag_of(Tag &t, long n) { return t.tag(n) + 1; }

SHOWN long on_heap(char *b) {
  Stream *s = new File(4);
  use(s);
  long r = s->read(b, 9);
  s->close();
  delete s;
  return r;
}
SHOWN double via_pos(Stream *s) { return s->pos(); }
SHOWN long via_param(Stream *s, char *b) { return s->read(b, 16) + 1; }

// A table of functions in C style, next to classes: not a virtual call of one.
struct Dev { const struct Ops *ops; long state; };
struct Ops { long (*open)(Dev *); long (*io)(Dev *, long, long, long); };
SHOWN long c_table(Dev *d, long a) { return d->ops->io(d, a, 2, 3) + 1; }

long keep(int n, char *b) {
  Gz g;
  Cube c;
  use(&g);
  use(&c);
  return total_area(&c, n) + box_tag(&c, n) + tag_of(c, n) + g.copy(b) + File::probe(&g);
}
