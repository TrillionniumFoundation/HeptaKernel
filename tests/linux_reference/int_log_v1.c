/* SPDX-License-Identifier: LGPL-2.1-or-later */
/* Ordinary host adapter; the fixed original implementation is unchanged. */
#include <limits.h>
#include <stdint.h>
#include "int_log_v1_locked/lib/math/int_log.c"

_Static_assert(CHAR_BIT == 8, "8-bit bytes required");
_Static_assert(UCHAR_MAX == UINT8_MAX && sizeof(u8) == 1, "exact 8-bit u8");
_Static_assert(USHRT_MAX == UINT16_MAX && sizeof(u16) == 2, "exact 16-bit u16");
_Static_assert(UINT_MAX == UINT32_MAX && sizeof(u32) == 4, "exact 32-bit u32");
_Static_assert(ULLONG_MAX == UINT64_MAX && sizeof(u64) == 8, "exact 64-bit u64");
_Static_assert(INT_MAX == INT32_MAX && INT_MIN == INT32_MIN, "32-bit int required");
_Static_assert(sizeof(unsigned short) == 2, "16-bit table entries required");
_Static_assert(sizeof(unsigned int) == 4, "32-bit original result required");

__attribute__((visibility("default")))
uint64_t reference_linux_intlog2_v1(uint64_t raw_value)
{
    unsigned int numeric;
    heptakernel_int_log_v1_warning_count = 0;
    numeric = intlog2((u32)raw_value);
    return ((uint64_t)heptakernel_int_log_v1_warning_count << 32) | numeric;
}

__attribute__((visibility("default")))
uint64_t reference_linux_intlog10_v1(uint64_t raw_value)
{
    unsigned int numeric;
    heptakernel_int_log_v1_warning_count = 0;
    numeric = intlog10((u32)raw_value);
    return ((uint64_t)heptakernel_int_log_v1_warning_count << 32) | numeric;
}
