// SPDX-License-Identifier: GPL-2.0-only
/* Ordinary host reference: include the unchanged Linux source and header. */
#include <stdint.h>
#include <limits.h>

static volatile unsigned int heptakernel_reciprocal_original_entries;
static volatile unsigned int heptakernel_reciprocal_warning_requests;

#include "reciprocal_div_v1_locked/lib/math/reciprocal_div.c"

_Static_assert(CHAR_BIT == 8, "8-bit bytes required");
_Static_assert(sizeof(u8) * CHAR_BIT == 8, "u8 width");
_Static_assert(sizeof(u32) * CHAR_BIT == 32, "u32 width");
_Static_assert(sizeof(u64) * CHAR_BIT == 64, "u64 width");
_Static_assert(sizeof(unsigned int) * CHAR_BIT == 32 && UINT_MAX == UINT32_MAX,
               "32-bit unsigned int required");
_Static_assert(sizeof(unsigned long long) * CHAR_BIT == 64 &&
               ULLONG_MAX == UINT64_MAX, "64-bit unsigned long long required");
_Static_assert(sizeof(uint64_t) * CHAR_BIT == 64, "raw input width");
_Static_assert(UCHAR_MAX == UINT8_MAX, "unsigned char range");

static void reset_reference_observations(void)
{
    heptakernel_reciprocal_original_entries = 0;
    heptakernel_reciprocal_warning_requests = 0;
}

__attribute__((visibility("default")))
uint64_t reference_linux_reciprocal_value_v1(uint64_t raw_divisor)
{
    u32 divisor = (u32)raw_divisor;
    reset_reference_observations();
    if (divisor == 0)
        return UINT64_MAX;
    ++heptakernel_reciprocal_original_entries;
    struct reciprocal_value value = reciprocal_value(divisor);
    return (uint64_t)value.m | ((uint64_t)value.sh1 << 32) |
           ((uint64_t)value.sh2 << 40);
}

__attribute__((visibility("default")))
uint64_t reference_linux_reciprocal_divide_v1(uint64_t raw_dividend, uint64_t descriptor)
{
    unsigned int first = (unsigned int)((descriptor >> 32) & 255u);
    unsigned int second = (unsigned int)((descriptor >> 40) & 255u);
    reset_reference_observations();
    if ((descriptor >> 48) != 0 || first >= 32 || second >= 32)
        return UINT64_MAX;
    struct reciprocal_value value = {
        .m = (u32)descriptor, .sh1 = (u8)first, .sh2 = (u8)second
    };
    ++heptakernel_reciprocal_original_entries;
    return (uint64_t)reciprocal_divide((u32)raw_dividend, value);
}

__attribute__((visibility("default")))
uint64_t reference_linux_reciprocal_value_adv_v1(uint64_t raw_divisor, uint64_t raw_precision)
{
    u32 divisor = (u32)raw_divisor;
    u8 precision = (u8)raw_precision;
    reset_reference_observations();
    if (divisor == 0 || divisor > UINT32_C(0x80000000))
        return UINT64_MAX;
    unsigned int exponent = (unsigned int)fls(divisor - 1);
    if ((unsigned int)precision > 32u + exponent)
        return UINT64_MAX;
    ++heptakernel_reciprocal_original_entries;
    struct reciprocal_value_adv value = reciprocal_value_adv(divisor, precision);
    return (uint64_t)value.m | ((uint64_t)value.sh << 32) |
           ((uint64_t)value.exp << 40) | ((uint64_t)!!value.is_wide_m << 48);
}

__attribute__((visibility("default")))
uint64_t reference_linux_reciprocal_observations_v1(void)
{
    return (uint64_t)heptakernel_reciprocal_original_entries |
           ((uint64_t)heptakernel_reciprocal_warning_requests << 32);
}
