// A record whose address is passed on as a number before the code stores to it
// (record-address.test).
struct timespec {
  long tv_sec, tv_nsec;
};
extern int nanosleep(const struct timespec *, struct timespec *);
extern void prepare(void *);

int nap(long s) {
  struct timespec ts;
  prepare(&ts);
  ts.tv_sec = s;
  ts.tv_nsec = 0;
  return nanosleep(&ts, 0);
}
