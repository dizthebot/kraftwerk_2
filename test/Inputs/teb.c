// Reads of the x64 TEB through gs (NtCurrentTeb()), its self pointer and
// the PEB; see teb.test.
typedef unsigned long long u64;
int __kraftwerk_iat[1];
static inline u64 gs(unsigned off) {
  u64 v;
  __asm__ volatile("mov %%gs:(%1), %0" : "=r"(v) : "r"((u64)off));
  return v;
}
u64 tls_array(void) { return gs(0x58); }
unsigned being_debugged(void) { return *(volatile unsigned char *)(gs(0x60) + 2); }
u64 peb_via_self(void) { return *(volatile u64 *)(gs(0x30) + 0x60); }
unsigned last_error(void) { return (unsigned)gs(0x68); }
