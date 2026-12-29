/* SPDX-License-Identifier: GPL-2.0-only */
/* Ordinary LP64 result-pair adapter; original C and header remain unchanged. */
#include <limits.h>
#include <stdint.h>
#include "rational_v1_locked/lib/math/rational.c"

_Static_assert(CHAR_BIT == 8, "8-bit bytes required");
_Static_assert(sizeof(unsigned long) == 8 && ULONG_MAX == UINT64_MAX,
               "exact 64-bit unsigned long required");
_Static_assert(sizeof(unsigned int) == 4 && UINT_MAX == UINT32_MAX,
               "32-bit unsigned int required for original 2u conversion");
_Static_assert(sizeof(uint64_t) == 8, "exact 64-bit carrier required");
_Static_assert(UCHAR_MAX == 255, "exact unsigned output bytes required");

static volatile unsigned long heptakernel_rational_v1_original_calls;

__attribute__((visibility("default")))
uint64_t reference_linux_rational_best_approximation64_v1(
    unsigned char *root, uint64_t length, uint64_t n, uint64_t d,
    uint64_t max_n, uint64_t max_d)
{
    unsigned long numerator, denominator;
    unsigned int index;
    heptakernel_rational_v1_original_calls = 0;
    if (length < UINT64_C(16) || length > UINT64_C(9223372036854775807))
        return UINT64_C(18446744073709551360);
    heptakernel_rational_v1_original_calls += 1;
    rational_best_approximation((unsigned long)n, (unsigned long)d,
                               (unsigned long)max_n, (unsigned long)max_d,
                               &numerator, &denominator);
    for (index = 0; index < 8; ++index) {
        root[index] = (unsigned char)(numerator >> (8 * index));
        root[8 + index] = (unsigned char)(denominator >> (8 * index));
    }
    return UINT64_C(0);
}

__attribute__((visibility("default")))
uint64_t reference_linux_rational_original_calls_v1(void)
{
    return (uint64_t)heptakernel_rational_v1_original_calls;
}
