// Reads of KUSER_SHARED_DATA (0x7FFE0000 in every Windows process); see
// kuser-shared-data.test.
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
#define AT(t, a) (*(volatile t *)(a))
int __kraftwerk_iat[1];

u32 major(void) { return AT(u32, 0x7ffe026c); }
u32 major_byte1(void) { return AT(u8, 0x7ffe026d); }
u64 ticks(void) { return AT(u64, 0x7ffe0320); }
u32 debugger(void) { return AT(u8, 0x7ffe02d4); }

u32 feature(u32 i) { return i < 64 ? AT(u8, 0x7ffe0274ull + i) : 0; }
