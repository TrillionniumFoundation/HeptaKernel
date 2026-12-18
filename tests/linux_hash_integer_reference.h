/* SPDX-License-Identifier: GPL-2.0 */
/* Complete selected Linux 7595a62d hash.h bodies; generic LP64 reference only. */
#ifndef HEPTAKERNEL_LINUX_HASH_INTEGER_REFERENCE_H
#define HEPTAKERNEL_LINUX_HASH_INTEGER_REFERENCE_H
#include <limits.h>
#include <stdint.h>
typedef uint32_t u32;
typedef uint64_t u64;
_Static_assert(CHAR_BIT == 8, "eight-bit bytes");
_Static_assert(sizeof(unsigned int) * CHAR_BIT == 32, "unsigned int bits domain");
_Static_assert(sizeof(unsigned long) * CHAR_BIT == 64, "LP64 generic branch");
_Static_assert(sizeof(unsigned long long) * CHAR_BIT == 64, "GOLDEN_RATIO_64 type");
_Static_assert(sizeof(u32) * CHAR_BIT == 32 && sizeof(u64) * CHAR_BIT == 64, "Linux fixed widths");
#define BITS_PER_LONG 64
#define GOLDEN_RATIO_32 0x61C88647
#define GOLDEN_RATIO_64 0x61C8864680B583EBull
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define HEPTAKERNEL_HASH_DEFINED_ALWAYS_INLINE 1
#endif
#define __hash_32_generic linux_reference_hash_32_mix
#define __hash_32 linux_reference_hash_32_mix
#define hash_32 linux_reference_hash_32_generic
#define hash_64_generic linux_reference_hash_64_generic

static inline u32 __hash_32_generic(u32 val)
{
	return val * GOLDEN_RATIO_32;
}

static inline u32 hash_32(u32 val, unsigned int bits)
{
	/* High bits are more random, so use them. */
	return __hash_32(val) >> (32 - bits);
}

static __always_inline u32 hash_64_generic(u64 val, unsigned int bits)
{
#if BITS_PER_LONG == 64
	/* 64x64-bit multiply is efficient on all 64-bit processors */
	return val * GOLDEN_RATIO_64 >> (64 - bits);
#else
	/* Hash 64 bits using only 32x32-bit multiply. */
	return hash_32((u32)val ^ __hash_32(val >> 32), bits);
#endif
}

#undef hash_64_generic
#undef hash_32
#undef __hash_32
#undef __hash_32_generic
#ifdef HEPTAKERNEL_HASH_DEFINED_ALWAYS_INLINE
#undef __always_inline
#undef HEPTAKERNEL_HASH_DEFINED_ALWAYS_INLINE
#endif
#undef GOLDEN_RATIO_64
#undef GOLDEN_RATIO_32
#undef BITS_PER_LONG

/* Adapters define a status outside every successful u32 result.
 * No selected Linux body is called for an undefined shift count. */
static inline uint64_t linux_reference_hash_32_checked(uint32_t value, uint32_t bits)
{
	if (bits == 0 || bits > 32)
		return UINT64_C(4294967296);
	return (uint64_t)linux_reference_hash_32_generic(value, bits);
}

static inline uint64_t linux_reference_hash_64_generic_checked(uint64_t value, uint32_t bits)
{
	if (bits == 0 || bits > 64)
		return UINT64_C(4294967296);
	return (uint64_t)linux_reference_hash_64_generic(value, bits);
}
#endif
