/* SPDX-License-Identifier: GPL-2.0-only */
/* Fixed Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d numeric bodies.
 * The entire upstream files and exact name/storage relations are retained.
 */
#ifndef HEPTAKERNEL_LINUX_LCM_REFERENCE_H
#define HEPTAKERNEL_LINUX_LCM_REFERENCE_H
#include <limits.h>
#include <stdint.h>
_Static_assert(CHAR_BIT == 8, "eight-bit bytes required");
_Static_assert(sizeof(unsigned long) == 8, "LP64 unsigned long required");
_Static_assert(ULONG_MAX == UINT64_MAX, "unsigned long must have 64 value bits");
#if defined(CONFIG_CPU_NO_EFFICIENT_FFS) || defined(swap)
#error "standalone fixed-reference macro environment required"
#endif
#define CONFIG_CPU_NO_EFFICIENT_FFS 1
#define swap(a, b) do { unsigned long hepta_reference_swap_tmp = (a); (a) = (b); (b) = hepta_reference_swap_tmp; } while (0)

static unsigned long linux_reference_gcd(unsigned long a, unsigned long b)
{
	unsigned long r = a | b;

	if (!a || !b)
		return r;

#if !defined(CONFIG_CPU_NO_EFFICIENT_FFS)
	if (static_branch_likely(&efficient_ffs_key))
		return binary_gcd(a, b);
#endif

	/* Isolate lsbit of r */
	r &= -r;

	while (!(b & r))
		b >>= 1;
	if (b == r)
		return r;

	for (;;) {
		while (!(a & r))
			a >>= 1;
		if (a == r)
			return r;
		if (a == b)
			return a;

		if (a < b)
			swap(a, b);
		a -= b;
		a >>= 1;
		if (a & r)
			a += b;
		a >>= 1;
	}
}

static unsigned long linux_reference_lcm(unsigned long a, unsigned long b)
{
	if (a && b)
		return (a / linux_reference_gcd(a, b)) * b;
	else
		return 0;
}

static unsigned long linux_reference_lcm_not_zero(unsigned long a, unsigned long b)
{
	unsigned long l = linux_reference_lcm(a, b);

	if (l)
		return l;

	return (b ? : a);
}

#undef swap
#undef CONFIG_CPU_NO_EFFICIENT_FFS
#endif
