/* SPDX-License-Identifier: GPL-2.0 */
/* Whole Linux 7595a62d generic definitions; fixed LP64 host adapters. */
#ifndef HEPTAKERNEL_LINUX_BIT_SCAN_REFERENCE_H
#define HEPTAKERNEL_LINUX_BIT_SCAN_REFERENCE_H
#include <limits.h>
#include <stdint.h>
#include <string.h>
typedef uint64_t __u64;
_Static_assert(CHAR_BIT == 8, "eight-bit bytes");
_Static_assert(sizeof(int) == sizeof(uint32_t) && sizeof(int) * CHAR_BIT == 32, "int32 width");
_Static_assert(INT_MAX == 2147483647 && INT_MIN == (-2147483647 - 1), "two's complement int32");
_Static_assert((-2 >> 1) == -1, "arithmetic signed right shift");
_Static_assert(sizeof(unsigned int) * CHAR_BIT == 32 && UINT_MAX == UINT32_MAX, "unsigned int32");
_Static_assert(sizeof(unsigned long) * CHAR_BIT == 64 && ULONG_MAX == UINT64_MAX, "LP64 long");
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define HEPTAKERNEL_BIT_SCAN_LOCAL_ALWAYS_INLINE 1
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#define HEPTAKERNEL_BIT_SCAN_LOCAL_ATTRIBUTE_CONST 1
#endif
#ifndef BITS_PER_LONG
#define BITS_PER_LONG 64
#define HEPTAKERNEL_BIT_SCAN_LOCAL_BITS_PER_LONG 1
#elif BITS_PER_LONG != 64
#error The pinned reference requires BITS_PER_LONG 64
#endif

static inline __attribute_const__ int generic_ffs(int x)
{
	int r = 1;

	if (!x)
		return 0;
	if (!(x & 0xffff)) {
		x >>= 16;
		r += 16;
	}
	if (!(x & 0xff)) {
		x >>= 8;
		r += 8;
	}
	if (!(x & 0xf)) {
		x >>= 4;
		r += 4;
	}
	if (!(x & 3)) {
		x >>= 2;
		r += 2;
	}
	if (!(x & 1)) {
		x >>= 1;
		r += 1;
	}
	return r;
}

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

static __always_inline __attribute_const__ unsigned int generic___fls(unsigned long word)
{
	unsigned int num = BITS_PER_LONG - 1;

#if BITS_PER_LONG == 64
	if (!(word & (~0ul << 32))) {
		num -= 32;
		word <<= 32;
	}
#endif
	if (!(word & (~0ul << (BITS_PER_LONG-16)))) {
		num -= 16;
		word <<= 16;
	}
	if (!(word & (~0ul << (BITS_PER_LONG-8)))) {
		num -= 8;
		word <<= 8;
	}
	if (!(word & (~0ul << (BITS_PER_LONG-4)))) {
		num -= 4;
		word <<= 4;
	}
	if (!(word & (~0ul << (BITS_PER_LONG-2)))) {
		num -= 2;
		word <<= 2;
	}
	if (!(word & (~0ul << (BITS_PER_LONG-1))))
		num -= 1;
	return num;
}

#ifdef __fls
#error Existing __fls macro would change the frozen generic reference binding
#endif
#define __fls(word) generic___fls(word)

static __always_inline __attribute_const__ int fls64(__u64 x)
{
	if (x == 0)
		return 0;
	return __fls(x) + 1;
}
#undef __fls
static inline uint32_t linux_reference_ffs(uint32_t word)
{
    int original_word;
    memcpy(&original_word, &word, sizeof(original_word));
    return (uint32_t)generic_ffs(original_word);
}
static inline uint32_t linux_reference_fls(uint32_t word)
{
    return (uint32_t)generic_fls(word);
}
static inline uint32_t linux_reference_fls64(uint64_t word)
{
    return (uint32_t)fls64(word);
}
#ifdef HEPTAKERNEL_BIT_SCAN_LOCAL_BITS_PER_LONG
#undef BITS_PER_LONG
#undef HEPTAKERNEL_BIT_SCAN_LOCAL_BITS_PER_LONG
#endif
#ifdef HEPTAKERNEL_BIT_SCAN_LOCAL_ATTRIBUTE_CONST
#undef __attribute_const__
#undef HEPTAKERNEL_BIT_SCAN_LOCAL_ATTRIBUTE_CONST
#endif
#ifdef HEPTAKERNEL_BIT_SCAN_LOCAL_ALWAYS_INLINE
#undef __always_inline
#undef HEPTAKERNEL_BIT_SCAN_LOCAL_ALWAYS_INLINE
#endif
#endif
