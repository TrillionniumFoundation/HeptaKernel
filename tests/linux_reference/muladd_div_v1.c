// SPDX-License-Identifier: GPL-2.0-only
/* Ordinary host reference: all algorithm bodies and macros remain unchanged. */
#include <linux/types.h>

#if !defined(__CHAR_BIT__) || __CHAR_BIT__ != 8
#error "This reference requires 8-bit bytes"
#endif
#if !defined(__LONG_WIDTH__) || __LONG_WIDTH__ != 64
#error "This reference requires the original LP64 generic branch"
#endif
#if !defined(__SIZEOF_INT128__) || __SIZEOF_INT128__ != 16
#error "This reference requires the compiler's native unsigned int128 type"
#endif
#if BITS_PER_LONG != 64 || CONFIG_ARCH_SUPPORTS_INT128 != 1
#error "Unexpected reference configuration"
#endif
#if defined(mul_u64_add_u64_div_u64) || defined(test_mul_u64_add_u64_div_u64) || defined(BITS_PER_ITER)
#error "An architecture/test/iteration override must not replace the generic original"
#endif
#if defined(_LINUX_MATH64_H) || defined(__VDSO_MATH64_H) || defined(_ASM_GENERIC_DIV64_H)
#error "The original header bodies must not be bypassed"
#endif
_Static_assert(sizeof(unsigned int)*__CHAR_BIT__ == 32,"unsigned int width");
_Static_assert(sizeof(unsigned long)*__CHAR_BIT__ == 64,"LP64 unsigned long width");
_Static_assert(sizeof(unsigned long long)*__CHAR_BIT__ == 64,"unsigned long long width");
_Static_assert(sizeof(u32)*__CHAR_BIT__ == 32,"u32 width");
_Static_assert(sizeof(u64)*__CHAR_BIT__ == 64,"u64 width");
_Static_assert(sizeof(u128)*__CHAR_BIT__ == 128,"u128 width");
_Static_assert(sizeof(uint64_t)*__CHAR_BIT__ == 64,"wrapper carrier width");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__,"qualified native host byte order");

static volatile u32 heptakernel_muladd_original_entries;
#include "muladd_div_v1_locked/lib/math/div64.c"
_Static_assert(BITS_PER_ITER == 32,"original generic iteration width");

#define HEPTAKERNEL_EXPORT __attribute__((visibility("default")))

HEPTAKERNEL_EXPORT uint64_t
reference_linux_mul_u64_add_u64_div_u64_v1(uint64_t a,uint64_t b,uint64_t c,uint64_t d)
{
    heptakernel_muladd_original_entries=0;
    if (!d)
        return ~0ULL;
    ++heptakernel_muladd_original_entries;
    return mul_u64_add_u64_div_u64(a,b,c,d);
}

HEPTAKERNEL_EXPORT uint64_t
reference_linux_mul_u64_u64_div_u64_v1(uint64_t a,uint64_t b,uint64_t d)
{
    heptakernel_muladd_original_entries=0;
    if (!d)
        return ~0ULL;
    ++heptakernel_muladd_original_entries;
    return mul_u64_u64_div_u64(a,b,d);
}

HEPTAKERNEL_EXPORT uint64_t
reference_linux_mul_u64_u64_div_u64_roundup_v1(uint64_t a,uint64_t b,uint64_t d)
{
    heptakernel_muladd_original_entries=0;
    if (!d)
        return ~0ULL;
    ++heptakernel_muladd_original_entries;
    return mul_u64_u64_div_u64_roundup(a,b,d);
}

HEPTAKERNEL_EXPORT uint64_t reference_linux_muladd_div_observations_v1(void)
{
    return heptakernel_muladd_original_entries;
}
