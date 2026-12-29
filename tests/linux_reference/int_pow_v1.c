/* SPDX-License-Identifier: GPL-2.0-only */
/* Host ABI adapter: the fixed Linux function body is included unchanged. */
#include <limits.h>
#include <stdint.h>
#include "int_pow_v1_locked/lib/math/int_pow.c"

_Static_assert(CHAR_BIT == 8, "8-bit bytes required");
_Static_assert(sizeof(u64) == 8, "u64 width required");
_Static_assert(sizeof(unsigned int) == 4, "32-bit unsigned int required");
_Static_assert(UINT_MAX == UINT32_MAX, "exact unsigned-int value width");
_Static_assert(ULLONG_MAX == UINT64_MAX, "exact u64 value width");

__attribute__((visibility("default")))
uint64_t reference_linux_int_pow_v1(uint64_t base, uint64_t raw_exp)
{
    return (uint64_t)int_pow((u64)base, (unsigned int)raw_exp);
}
