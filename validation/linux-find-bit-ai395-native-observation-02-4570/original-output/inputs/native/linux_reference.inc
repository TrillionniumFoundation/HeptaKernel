/* SPDX-License-Identifier: GPL-2.0-or-later
 * Exact selected Linux@7595a62d definitions; adapter declarations below are authored.
 * lib/find_bit.c retains its original Red Hat/IBM/Yury Norov notice in the full
 * frozen input. The generic___ffs slice is GPL-2.0.
 */
#define BITS_PER_LONG 64
#ifdef __always_inline
#undef __always_inline
#endif
#ifdef __attribute_const__
#undef __attribute_const__
#endif
#define __always_inline inline
#define __attribute_const__ __attribute__((const))
#define generic___ffs reference_generic_ffs
#define __ffs(word) reference_generic_ffs(word)
#define unlikely(x) (x)
static inline unsigned long reference_min(unsigned long a, unsigned long b) {
    return a < b ? a : b;
}
#define min(a,b) reference_min((a),(b))
#define _find_first_bit reference_find_first_bit
#define _find_first_zero_bit reference_find_first_zero_bit
#define _find_next_bit reference_find_next_bit
#define _find_next_zero_bit reference_find_next_zero_bit

#define BITMAP_FIRST_WORD_MASK(start) (~0UL << ((start) & (BITS_PER_LONG - 1)))

static __always_inline __attribute_const__ unsigned int generic___ffs(unsigned long word)
{
	unsigned int num = 0;

#if BITS_PER_LONG == 64
	if ((word & 0xffffffff) == 0) {
		num += 32;
		word >>= 32;
	}
#endif
	if ((word & 0xffff) == 0) {
		num += 16;
		word >>= 16;
	}
	if ((word & 0xff) == 0) {
		num += 8;
		word >>= 8;
	}
	if ((word & 0xf) == 0) {
		num += 4;
		word >>= 4;
	}
	if ((word & 0x3) == 0) {
		num += 2;
		word >>= 2;
	}
	if ((word & 0x1) == 0)
		num += 1;
	return num;
}

#define FIND_FIRST_BIT(FETCH, MUNGE, size)					\
({										\
	unsigned long idx, val, sz = (size);					\
										\
	for (idx = 0; idx * BITS_PER_LONG < sz; idx++) {			\
		val = (FETCH);							\
		if (val) {							\
			sz = min(idx * BITS_PER_LONG + __ffs(MUNGE(val)), sz);	\
			break;							\
		}								\
	}									\
										\
	sz;									\
})

#define FIND_NEXT_BIT(FETCH, MUNGE, size, start)				\
({										\
	unsigned long mask, idx, tmp, sz = (size), __start = (start);		\
										\
	if (unlikely(__start >= sz))						\
		goto out;							\
										\
	mask = MUNGE(BITMAP_FIRST_WORD_MASK(__start));				\
	idx = __start / BITS_PER_LONG;						\
										\
	for (tmp = (FETCH) & mask; !tmp; tmp = (FETCH)) {			\
		if ((idx + 1) * BITS_PER_LONG >= sz)				\
			goto out;						\
		idx++;								\
	}									\
										\
	sz = min(idx * BITS_PER_LONG + __ffs(MUNGE(tmp)), sz);			\
out:										\
	sz;									\
})

unsigned long _find_first_bit(const unsigned long *addr, unsigned long size)
{
	return FIND_FIRST_BIT(addr[idx], /* nop */, size);
}

unsigned long _find_first_zero_bit(const unsigned long *addr, unsigned long size)
{
	return FIND_FIRST_BIT(~addr[idx], /* nop */, size);
}

unsigned long _find_next_bit(const unsigned long *addr, unsigned long nbits, unsigned long start)
{
	return FIND_NEXT_BIT(addr[idx], /* nop */, nbits, start);
}

unsigned long _find_next_zero_bit(const unsigned long *addr, unsigned long nbits,
					 unsigned long start)
{
	return FIND_NEXT_BIT(~addr[idx], /* nop */, nbits, start);
}

#undef _find_first_bit
#undef _find_first_zero_bit
#undef _find_next_bit
#undef _find_next_zero_bit
#undef __ffs
#undef generic___ffs
#undef min
#undef unlikely
#undef __always_inline
#undef __attribute_const__
