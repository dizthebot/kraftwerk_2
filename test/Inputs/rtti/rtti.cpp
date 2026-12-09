// C++ classes with RTTI, built without a C++ runtime: the runtime's
// type_info vtables are defined here.
#ifdef _MSC_VER
#ifdef _M_IX86
#pragma comment(linker, "/alternatename:??_7type_info@@6B@=_fake_vtable")
#else
#pragma comment(linker, "/alternatename:??_7type_info@@6B@=fake_vtable")
#endif
extern "C" const void *fake_vtable[4] = {};
#else
extern "C" const void *cti[4] __asm__("_ZTVN10__cxxabiv117__class_type_infoE") = {};
extern "C" const void *sti[4] __asm__("_ZTVN10__cxxabiv120__si_class_type_infoE") = {};
extern "C" const void *vti[4] __asm__("_ZTVN10__cxxabiv121__vmi_class_type_infoE") = {};
#endif

namespace shapes {
struct Shape {
  virtual ~Shape() {}
  virtual int area() const = 0;
  virtual int sides() const { return 0; }
};
class Square : public Shape {
public:
  int s;
  explicit Square(int s) : s(s) {}
  int area() const override { return s * s; }
  int sides() const override { return 4; }
  // Virtual calls on this: sides() is the same in every class holding
  // describe (resolved), area() is overridden in Box (not).
  virtual int describe() const { return sides() * 100 + area(); }
};
} // namespace shapes

struct Named {
  virtual const char *name() const { return "named"; }
  virtual ~Named() {}
};

template <typename T> class Box : public shapes::Square, public Named {
public:
  T extra;
  Box(int s, T e) : Square(s), extra(e) {}
  int area() const override { return Square::area() + int(extra); }
  const char *name() const override { return "box"; }
};

extern "C" void operator_delete_stub(void *) {}
void operator delete(void *p) noexcept { operator_delete_stub(p); }
void operator delete(void *p, decltype(sizeof 0)) noexcept { operator_delete_stub(p); }
inline void *operator new(decltype(sizeof 0), void *p) noexcept { return p; }
extern "C" int _purecall() { return 0; }
extern "C" void __cxa_pure_virtual() {}

shapes::Shape *volatile g;
alignas(Box<char>) static unsigned char storage[sizeof(Box<char>)];
alignas(shapes::Square) static unsigned char storage2[sizeof(shapes::Square)];

#ifdef _MSC_VER
extern "C" int mainCRTStartup() {
#else
extern "C" int _start() {
#endif
  shapes::Shape *s = new (static_cast<void *>(storage)) Box<char>(3, 1);
  g = s;
  int d = g->area() + g->sides();
  g = new (static_cast<void *>(storage2)) shapes::Square(2);
  return d + static_cast<shapes::Square *>(g)->describe();
}
