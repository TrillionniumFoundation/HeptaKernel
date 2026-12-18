/* SPDX-License-Identifier: GPL-2.0 */
/* Complete Linux 7595a62d basic reciprocal bodies and LP64 helper adapters. */
#ifndef HEPTAKERNEL_LINUX_RECIPROCAL_REFERENCE_H
#define HEPTAKERNEL_LINUX_RECIPROCAL_REFERENCE_H
#include <limits.h>
#include <stdint.h>
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint8_t u8;
_Static_assert(sizeof(unsigned int) * CHAR_BIT == 32, "Linux generic fls width");
_Static_assert(sizeof(unsigned long) * CHAR_BIT == 64, "LP64 do_div branch");
_Static_assert(sizeof(unsigned long long) * CHAR_BIT == 64, "Linux 1ULL width");
#ifdef __always_inline
#undef __always_inline
#endif
#define __always_inline inline __attribute__((always_inline))
#ifdef __attribute_const__
#undef __attribute_const__
#endif
#define __attribute_const__ __attribute__((const))
struct reciprocal_value {
	u32 m;
	u8 sh1, sh2;
};

static __always_inline __attribute_const__ int generic_fls(unsigned int x)
{
	int r = 32;

	if (!x)
		return 0;
	if (!(x & 0xffff0000u)) {
		x <<= 16;
		r -= 16;
	}
	if (!(x & 0xff000000u)) {
		x <<= 8;
		r -= 8;
	}
	if (!(x & 0xf0000000u)) {
		x <<= 4;
		r -= 4;
	}
	if (!(x & 0xc0000000u)) {
		x <<= 2;
		r -= 2;
	}
	if (!(x & 0x80000000u)) {
		x <<= 1;
		r -= 1;
	}
	return r;
}

# define do_div(n,base) ({					\
	uint32_t __base = (base);				\
	uint32_t __rem;						\
	__rem = ((uint64_t)(n)) % __base;			\
	(n) = ((uint64_t)(n)) / __base;				\
	__rem;							\
 })
#define fls(x) generic_fls(x)
#define min(a,b) ((a) < (b) ? (a) : (b))
#define max(a,b) ((a) > (b) ? (a) : (b))
struct reciprocal_value reciprocal_value(u32 d)
{
	struct reciprocal_value R;
	u64 m;
	int l;

	l = fls(d - 1);
	m = ((1ULL << 32) * ((1ULL << l) - d));
	do_div(m, d);
	++m;
	R.m = (u32)m;
	R.sh1 = min(l, 1);
	R.sh2 = max(l - 1, 0);

	return R;
}

static inline u32 reciprocal_divide(u32 a, struct reciprocal_value R)
{
	u32 t = (u32)(((u64)a * R.m) >> 32);
	return (t + ((a - t) >> R.sh1)) >> R.sh2;
}
#undef max
#undef min
#undef fls
#undef do_div
#undef __attribute_const__
#undef __always_inline
#endif
