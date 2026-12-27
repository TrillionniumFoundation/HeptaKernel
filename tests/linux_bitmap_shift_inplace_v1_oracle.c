/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Generated from the pinned generic Linux definitions. Test oracle only.
 * uint32_t/uint64_t instantiate unsigned-long numeric profiles on this host.
 * Each invocation passes the same aligned array as dst and src. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>
_Static_assert(CHAR_BIT == 8 && sizeof(unsigned int) == 4, "Linux unsigned-int profile");

#define BITS_PER_LONG 32
#define BITS_TO_LONGS(n) (((n) + 31u) / 32u)
#define BITMAP_LAST_WORD_MASK(n) (UINT32_MAX >> (-(n) & 31u))
void generic_left32(uint32_t *dst, const uint32_t *src,
			unsigned int shift, unsigned int nbits)
{
	int k;
	unsigned int lim = BITS_TO_LONGS(nbits);
	unsigned int off = shift/BITS_PER_LONG, rem = shift % BITS_PER_LONG;
	for (k = lim - off - 1; k >= 0; --k) {
		uint32_t upper, lower;

		/*
		 * If shift is not word aligned, take upper rem bits of
		 * word below and make them the bottom rem bits of result.
		 */
		if (rem && k > 0)
			lower = src[k - 1] >> (BITS_PER_LONG - rem);
		else
			lower = 0;
		upper = src[k] << rem;
		dst[k + off] = lower | upper;
	}
	if (off)
		memset(dst, 0, off*sizeof(uint32_t));
}
void generic_right32(uint32_t *dst, const uint32_t *src,
			unsigned shift, unsigned nbits)
{
	unsigned k, lim = BITS_TO_LONGS(nbits);
	unsigned off = shift/BITS_PER_LONG, rem = shift % BITS_PER_LONG;
	uint32_t mask = BITMAP_LAST_WORD_MASK(nbits);
	for (k = 0; off + k < lim; ++k) {
		uint32_t upper, lower;

		/*
		 * If shift is not word aligned, take lower rem bits of
		 * word above and make them the top rem bits of result.
		 */
		if (!rem || off + k + 1 >= lim)
			upper = 0;
		else {
			upper = src[off + k + 1];
			if (off + k + 1 == lim - 1)
				upper &= mask;
			upper <<= (BITS_PER_LONG - rem);
		}
		lower = src[off + k];
		if (off + k == lim - 1)
			lower &= mask;
		lower >>= rem;
		dst[k] = lower | upper;
	}
	if (off)
		memset(&dst[lim - off], 0, off*sizeof(uint32_t));
}
uint64_t oracle_inplace32(unsigned char *data, size_t length,
    uint64_t raw_shift, uint64_t raw_count, unsigned int right)
{
    unsigned int shift = (unsigned int)raw_shift, count = (unsigned int)raw_count;
    if (length > 4096u) return UINT64_MAX - 21u;
    if (!count) return 0;
    if (count > 32768u) return UINT64_MAX - 21u;
    size_t words = BITS_TO_LONGS(count), extent = words * (32u / 8u);
    if (extent > length || shift / 32u > words) return UINT64_MAX - 21u;
    uint32_t values[4096 / (32u / 8u)];
    memcpy(values, data, extent);
    if (right) generic_right32(values, values, shift, count);
    else generic_left32(values, values, shift, count);
    memcpy(data, values, extent);
    return 0;
}
#undef BITS_PER_LONG
#undef BITS_TO_LONGS
#undef BITMAP_LAST_WORD_MASK

#define BITS_PER_LONG 64
#define BITS_TO_LONGS(n) (((n) + 63u) / 64u)
#define BITMAP_LAST_WORD_MASK(n) (UINT64_MAX >> (-(n) & 63u))
void generic_left64(uint64_t *dst, const uint64_t *src,
			unsigned int shift, unsigned int nbits)
{
	int k;
	unsigned int lim = BITS_TO_LONGS(nbits);
	unsigned int off = shift/BITS_PER_LONG, rem = shift % BITS_PER_LONG;
	for (k = lim - off - 1; k >= 0; --k) {
		uint64_t upper, lower;

		/*
		 * If shift is not word aligned, take upper rem bits of
		 * word below and make them the bottom rem bits of result.
		 */
		if (rem && k > 0)
			lower = src[k - 1] >> (BITS_PER_LONG - rem);
		else
			lower = 0;
		upper = src[k] << rem;
		dst[k + off] = lower | upper;
	}
	if (off)
		memset(dst, 0, off*sizeof(uint64_t));
}
void generic_right64(uint64_t *dst, const uint64_t *src,
			unsigned shift, unsigned nbits)
{
	unsigned k, lim = BITS_TO_LONGS(nbits);
	unsigned off = shift/BITS_PER_LONG, rem = shift % BITS_PER_LONG;
	uint64_t mask = BITMAP_LAST_WORD_MASK(nbits);
	for (k = 0; off + k < lim; ++k) {
		uint64_t upper, lower;

		/*
		 * If shift is not word aligned, take lower rem bits of
		 * word above and make them the top rem bits of result.
		 */
		if (!rem || off + k + 1 >= lim)
			upper = 0;
		else {
			upper = src[off + k + 1];
			if (off + k + 1 == lim - 1)
				upper &= mask;
			upper <<= (BITS_PER_LONG - rem);
		}
		lower = src[off + k];
		if (off + k == lim - 1)
			lower &= mask;
		lower >>= rem;
		dst[k] = lower | upper;
	}
	if (off)
		memset(&dst[lim - off], 0, off*sizeof(uint64_t));
}
uint64_t oracle_inplace64(unsigned char *data, size_t length,
    uint64_t raw_shift, uint64_t raw_count, unsigned int right)
{
    unsigned int shift = (unsigned int)raw_shift, count = (unsigned int)raw_count;
    if (length > 4096u) return UINT64_MAX - 21u;
    if (!count) return 0;
    if (count > 32768u) return UINT64_MAX - 21u;
    size_t words = BITS_TO_LONGS(count), extent = words * (64u / 8u);
    if (extent > length || shift / 64u > words) return UINT64_MAX - 21u;
    uint64_t values[4096 / (64u / 8u)];
    memcpy(values, data, extent);
    if (right) generic_right64(values, values, shift, count);
    else generic_left64(values, values, shift, count);
    memcpy(data, values, extent);
    return 0;
}
#undef BITS_PER_LONG
#undef BITS_TO_LONGS
#undef BITMAP_LAST_WORD_MASK
