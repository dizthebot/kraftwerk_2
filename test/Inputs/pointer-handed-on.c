// Arguments handed on untouched through a function pointer: nothing but the
// calls of the function itself tells that they are any.
#define N __attribute__((noinline))
struct object;
struct table { long (*invoke)(struct object *, long, void *, long); };
struct object { struct table *table; };
volatile long sink;
N long invoke(struct object *o, long op, void *args, long n) { return o->table->invoke(o, op, args, n); }
N long invoke_then(struct object *o, long op, void *args, long n) { return o->table->invoke(o, op, args, n) + 1; }
// Nobody calls it: no more is known than what it uses itself.
long not_called(struct object *o, long op, void *args, long n) { return o->table->invoke(o, op, args, n); }
void _start(void) {
  extern struct object o;
  sink = invoke(&o, 1, &o, 4);
  sink = invoke_then(&o, 1, &o, 4);
}
struct object o;
