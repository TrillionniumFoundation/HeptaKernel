/* SPDX-License-Identifier: GPL-2.0-only */
/* Complete fixed Linux public int_sqrt body, with only storage/name changed. */
#ifndef HEPTAKERNEL_LINUX_INT_SQRT_REFERENCE_H
#define HEPTAKERNEL_LINUX_INT_SQRT_REFERENCE_H
#include <limits.h>
#if defined(__fls)
#error "The reference requires its explicit nonzero LP64 highest-bit helper"
#endif
_Static_assert(sizeof(unsigned long) == 8 && CHAR_BIT == 8, "LP64 reference word");
static unsigned long linux_reference_fls(unsigned long word)
{
    /* The original int_sqrt zero/one guard excludes __fls(0). */
    return 63UL - (unsigned long)__builtin_clzl(word);
}
#define __fls linux_reference_fls
static unsigned long linux_reference_int_sqrt(unsigned long x)
{
	unsigned long b, m, y = 0;

	if (x <= 1)
		return x;

	m = 1UL << (__fls(x) & ~1UL);
	while (m != 0) {
		b = y + m;
		y >>= 1;

		if (x >= b) {
			x -= b;
			y += m;
		}
		m >>= 2;
	}

	return y;
}
#undef __fls
#endif
