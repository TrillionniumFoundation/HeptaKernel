// SPDX-License-Identifier: GPL-2.0-only
/* Bounded owned-buffer adapters around complete unchanged Linux originals. */
#include <linux/types.h>
#include <linux/compiler.h>
#if __CHAR_BIT__ != 8 || __SIZEOF_POINTER__ != 8 || __LONG_WIDTH__ != 64
#error "An 8-bit-byte LP64 host is required"
#endif
#if defined(_LINUX_KSTRTOX_H) || defined(_LIB_KSTRTOX_H) || defined(__LINUX_OVERFLOW_H) || defined(_LINUX_CTYPE_H) || defined(_LINUX_MATH_H)
#error "Original semantic header bodies must not be bypassed"
#endif
#if defined(kstrtoudec64) || defined(kstrtodec64) || defined(_parse_integer_limit) || defined(check_mul_overflow) || defined(check_add_overflow) || defined(int_pow)
#error "Algorithm or overflow macro overrides are forbidden"
#endif
_Static_assert(sizeof(unsigned int)*__CHAR_BIT__==32,"unsigned int width");
_Static_assert(sizeof(unsigned long long)*__CHAR_BIT__==64,"u64 width");
_Static_assert(sizeof(long long)*__CHAR_BIT__==64,"s64 width");
_Static_assert(sizeof(u64)==8 && sizeof(s64)==8,"original scalar widths");
_Static_assert(sizeof(size_t)==8 && sizeof(uint64_t)==8,"carrier widths");
_Static_assert((char)255>0,"compile with -funsigned-char for captured bytes");
_Static_assert((s64)(1ULL<<63)==(-9223372036854775807LL-1),"two's-complement conversion");
_Static_assert((s64)~0ULL==-1,"unsigned-to-signed conversion");
static volatile u32 heptakernel_kstrtodec64_original_entries;
#pragma GCC visibility push(hidden)
#include "kstrtodec64_v1_locked/lib/ctype.c"
#include "kstrtodec64_v1_locked/lib/math/int_pow.c"
#include "kstrtodec64_v1_locked/lib/kstrtox.c"
#pragma GCC visibility pop
#define HEPTAKERNEL_EXPORT __attribute__((visibility("default")))
static int heptakernel_decimal_admitted(const unsigned char *captured,u64 captured_len,u64 output_len)
{
    u64 index;
    if (output_len!=8 || captured_len<1 || captured_len>4096)
        return 0;
    for (index=0;index<captured_len;++index)
        if (captured[index]==0)
            return 1;
    return 0;
}
static u64 heptakernel_decimal_load(const unsigned char *output)
{
    u64 value=0;
    unsigned int index;
    for (index=0;index<8;++index)
        value|=(u64)output[index]<<(index*8);
    return value;
}
static void heptakernel_decimal_store(unsigned char *output,u64 value)
{
    unsigned int index;
    for (index=0;index<8;++index)
        output[index]=(unsigned char)(value>>(index*8));
}

HEPTAKERNEL_EXPORT u64
reference_linux_kstrtoudec64_v1(const unsigned char *captured,u64 captured_len,
                       u64 raw_scale,unsigned char *output,u64 output_len)
{
    u64 value;
    int status;
    heptakernel_kstrtodec64_original_entries=0;
    if (!heptakernel_decimal_admitted(captured,captured_len,output_len))
        return (u64)(s64)-EINVAL;
    value=(u64)heptakernel_decimal_load(output);
    ++heptakernel_kstrtodec64_original_entries;
    status=kstrtoudec64((const char *)captured,(unsigned int)raw_scale,&value);
    heptakernel_decimal_store(output,(u64)value);
    return (u64)(s64)status;
}

HEPTAKERNEL_EXPORT u64
reference_linux_kstrtodec64_v1(const unsigned char *captured,u64 captured_len,
                       u64 raw_scale,unsigned char *output,u64 output_len)
{
    s64 value;
    int status;
    heptakernel_kstrtodec64_original_entries=0;
    if (!heptakernel_decimal_admitted(captured,captured_len,output_len))
        return (u64)(s64)-EINVAL;
    value=(s64)heptakernel_decimal_load(output);
    ++heptakernel_kstrtodec64_original_entries;
    status=kstrtodec64((const char *)captured,(unsigned int)raw_scale,&value);
    heptakernel_decimal_store(output,(u64)value);
    return (u64)(s64)status;
}

HEPTAKERNEL_EXPORT u64 reference_linux_kstrtodec64_observations_v1(void)
{
    /* Low32 entries; high32 fixed zero. There is no WARN counter. */
    return heptakernel_kstrtodec64_original_entries;
}
