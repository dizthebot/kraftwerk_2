#pragma once
// Small MSVC compatibility layer for GCC/Clang builtins used by Kraftwerk.
#if defined(_MSC_VER)
#include <intrin.h>
static inline unsigned kw_ctz32(unsigned x) {
  unsigned long i = 0;
  _BitScanForward(&i, x);
  return (unsigned)i;
}
static inline unsigned kw_clz32(unsigned x) {
  unsigned long i = 0;
  _BitScanReverse(&i, x);
  return 31u - (unsigned)i;
}
static inline unsigned kw_popcount32(unsigned x) { return (unsigned)__popcnt(x); }
static inline unsigned kw_ctz64(unsigned long long x) {
  unsigned long i = 0;
  _BitScanForward64(&i, x);
  return (unsigned)i;
}
static inline unsigned kw_clz64(unsigned long long x) {
  unsigned long i = 0;
  _BitScanReverse64(&i, x);
  return 63u - (unsigned)i;
}
static inline unsigned kw_popcount64(unsigned long long x) {
  return (unsigned)__popcnt64(x);
}
#ifndef __builtin_ctz
#define __builtin_ctz(x) kw_ctz32((unsigned)(x))
#endif
#ifndef __builtin_clz
#define __builtin_clz(x) kw_clz32((unsigned)(x))
#endif
#ifndef __builtin_popcount
#define __builtin_popcount(x) kw_popcount32((unsigned)(x))
#endif
#ifndef __builtin_ctzll
#define __builtin_ctzll(x) kw_ctz64((unsigned long long)(x))
#endif
#ifndef __builtin_clzll
#define __builtin_clzll(x) kw_clz64((unsigned long long)(x))
#endif
#ifndef __builtin_popcountll
#define __builtin_popcountll(x) kw_popcount64((unsigned long long)(x))
#endif
#ifndef __builtin_bswap32
#define __builtin_bswap32(x) ((unsigned)_byteswap_ulong((unsigned long)(x)))
#endif
#ifndef __builtin_bswap64
#define __builtin_bswap64(x) ((unsigned long long)_byteswap_uint64((unsigned long long)(x)))
#endif
#endif
