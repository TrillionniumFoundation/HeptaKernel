/* Standalone GNU11, x86-64 little-endian reference for Linux 7595a62d jhash.
 * The full original jhash body and the selected unaligned-read macros below
 * are byte-preserved. This adapter is not a replacement Linux kernel header.
 */
#ifndef HEPTAKERNEL_LINUX_JHASH_REFERENCE_H
#define HEPTAKERNEL_LINUX_JHASH_REFERENCE_H
#include "linux_jhash2_reference.h"
#include <stddef.h>
#if !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__)
#error "GNU byte-order definitions are required"
#endif
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "Linux x86-64 little-endian byte jhash");
#if defined(__scalar_type_to_expr_cases) || defined(__unqual_scalar_typeof) || defined(__always_unused) || defined(__get_unaligned_t) || defined(get_unaligned) || defined(fallthrough)
#error "The standalone adapter requires its own unaligned-read macro namespace"
#endif
/* Complete fixed generic u8 declarations, matching the existing u32 adapter. */
typedef unsigned char __u8;
typedef __u8  u8;

/* Fixed compiler_types.h C11 _Generic branch; USE_TYPEOF_UNQUAL is not selected. */
#define __scalar_type_to_expr_cases(type)				\
		unsigned type:	(unsigned type)0,			\
		signed type:	(signed type)0

#define __unqual_scalar_typeof(x) typeof(				\
		_Generic((x),						\
			 char:	(char)0,				\
			 __scalar_type_to_expr_cases(char),		\
			 __scalar_type_to_expr_cases(short),		\
			 __scalar_type_to_expr_cases(int),		\
			 __scalar_type_to_expr_cases(long),		\
			 __scalar_type_to_expr_cases(long long),	\
			 default: (x)))
#define __always_unused                 __attribute__((__unused__))
#define __get_unaligned_t(type, ptr) ({					\
	type *__get_unaligned_ctrl_type __always_unused = NULL;		\
	__unqual_scalar_typeof(*__get_unaligned_ctrl_type) __get_unaligned_val; \
	__builtin_memcpy(&__get_unaligned_val, (void *)(ptr),		\
			 sizeof(__get_unaligned_val));			\
	__get_unaligned_val;						\
})
#define get_unaligned(ptr)	__get_unaligned_t(typeof(*(ptr)), (ptr))

#define fallthrough __attribute__((__fallthrough__))
/* jhash - hash an arbitrary key
 * @k: sequence of bytes as key
 * @length: the length of the key
 * @initval: the previous hash, or an arbitrary value
 *
 * The generic version, hashes an arbitrary sequence of bytes.
 * No alignment or length assumptions are made about the input key.
 *
 * Returns the hash value of the key. The result depends on endianness.
 */
static inline u32 jhash(const void *key, u32 length, u32 initval)
{
	u32 a, b, c;
	const u8 *k = key;

	/* Set up the internal state */
	a = b = c = JHASH_INITVAL + length + initval;

	/* All but the last block: affect some 32 bits of (a,b,c) */
	while (length > 12) {
		a += get_unaligned((u32 *)k);
		b += get_unaligned((u32 *)(k + 4));
		c += get_unaligned((u32 *)(k + 8));
		__jhash_mix(a, b, c);
		length -= 12;
		k += 12;
	}
	/* Last block: affect all 32 bits of (c) */
	switch (length) {
	case 12: c += (u32)k[11]<<24;	fallthrough;
	case 11: c += (u32)k[10]<<16;	fallthrough;
	case 10: c += (u32)k[9]<<8;	fallthrough;
	case 9:  c += k[8];		fallthrough;
	case 8:  b += (u32)k[7]<<24;	fallthrough;
	case 7:  b += (u32)k[6]<<16;	fallthrough;
	case 6:  b += (u32)k[5]<<8;	fallthrough;
	case 5:  b += k[4];		fallthrough;
	case 4:  a += (u32)k[3]<<24;	fallthrough;
	case 3:  a += (u32)k[2]<<16;	fallthrough;
	case 2:  a += (u32)k[1]<<8;	fallthrough;
	case 1:  a += k[0];
		 __jhash_final(a, b, c);
		 break;
	case 0: /* Nothing left to add */
		break;
	}

	return c;
}

#undef fallthrough
#undef get_unaligned
#undef __get_unaligned_t
#undef __always_unused
#undef __unqual_scalar_typeof
#undef __scalar_type_to_expr_cases
#endif /* HEPTAKERNEL_LINUX_JHASH_REFERENCE_H */
