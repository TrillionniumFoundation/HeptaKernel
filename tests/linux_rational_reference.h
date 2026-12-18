/* SPDX-License-Identifier: GPL-2.0 */
/* Fixed Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d reference.
 * rational.c copyright (C) 2009 emlix GmbH / Oskar Schirmer and
 * (C) 2019 Trent Piepho. Full upstream files retained separately.
 * Function body changes only storage class and name.
 * The min binding below evaluates two unsigned-long arguments once and
 * returns the lesser, including the upstream right-operand-on-equality rule.
 */
#ifndef HEPTAKERNEL_LINUX_RATIONAL_REFERENCE_H
#define HEPTAKERNEL_LINUX_RATIONAL_REFERENCE_H
#include <limits.h>
#include <stdint.h>
_Static_assert(sizeof(unsigned long) == 8, "LP64 reference");
_Static_assert(ULONG_MAX == UINT64_MAX, "64-bit unsigned long maximum");
static unsigned long reference_min_unsigned_long(unsigned long x, unsigned long y)
{
    return x < y ? x : y;
}
#define min(x, y) reference_min_unsigned_long((x), (y))
static void reference_rational_best_approximation(
	unsigned long given_numerator, unsigned long given_denominator,
	unsigned long max_numerator, unsigned long max_denominator,
	unsigned long *best_numerator, unsigned long *best_denominator)
{
	/* n/d is the starting rational, which is continually
	 * decreased each iteration using the Euclidean algorithm.
	 *
	 * dp is the value of d from the prior iteration.
	 *
	 * n2/d2, n1/d1, and n0/d0 are our successively more accurate
	 * approximations of the rational.  They are, respectively,
	 * the current, previous, and two prior iterations of it.
	 *
	 * a is current term of the continued fraction.
	 */
	unsigned long n, d, n0, d0, n1, d1, n2, d2;
	n = given_numerator;
	d = given_denominator;
	n0 = d1 = 0;
	n1 = d0 = 1;

	for (;;) {
		unsigned long dp, a;

		if (d == 0)
			break;
		/* Find next term in continued fraction, 'a', via
		 * Euclidean algorithm.
		 */
		dp = d;
		a = n / d;
		d = n % d;
		n = dp;

		/* Calculate the current rational approximation (aka
		 * convergent), n2/d2, using the term just found and
		 * the two prior approximations.
		 */
		n2 = n0 + a * n1;
		d2 = d0 + a * d1;

		/* If the current convergent exceeds the maxes, then
		 * return either the previous convergent or the
		 * largest semi-convergent, the final term of which is
		 * found below as 't'.
		 */
		if ((n2 > max_numerator) || (d2 > max_denominator)) {
			unsigned long t = ULONG_MAX;

			if (d1)
				t = (max_denominator - d0) / d1;
			if (n1)
				t = min(t, (max_numerator - n0) / n1);

			/* This tests if the semi-convergent is closer than the previous
			 * convergent.  If d1 is zero there is no previous convergent as this
			 * is the 1st iteration, so always choose the semi-convergent.
			 */
			if (!d1 || 2u * t > a || (2u * t == a && d0 * dp > d1 * d)) {
				n1 = n0 + t * n1;
				d1 = d0 + t * d1;
			}
			break;
		}
		n0 = n1;
		n1 = n2;
		d0 = d1;
		d1 = d2;
	}
	*best_numerator = n1;
	*best_denominator = d1;
}

#undef min

/* Exact original KUnit structure and all eight parameter records. */
struct rational_test_param {
	unsigned long num, den;
	unsigned long max_num, max_den;
	unsigned long exp_num, exp_den;

	const char *name;
};

static const struct rational_test_param test_parameters[] = {
	{ 1230,	10,	100, 20,	100, 1,    "Exceeds bounds, semi-convergent term > 1/2 last term" },
	{ 34567,100, 	120, 20,	120, 1,    "Exceeds bounds, semi-convergent term < 1/2 last term" },
	{ 1, 30,	100, 10,	0, 1,	   "Closest to zero" },
	{ 1, 19,	100, 10,	1, 10,     "Closest to smallest non-zero" },
	{ 27,32,	16, 16,		11, 13,    "Use convergent" },
	{ 1155, 7735,	255, 255,	33, 221,   "Exact answer" },
	{ 87, 32,	70, 32,		68, 25,    "Semiconvergent, numerator limit" },
	{ 14533, 4626,	15000, 2400,	7433, 2366, "Semiconvergent, denominator limit" },
};

#endif
