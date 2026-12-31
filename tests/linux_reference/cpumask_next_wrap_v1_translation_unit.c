/* SPDX-License-Identifier: GPL-2.0-only */
/* Fixed LP64 host reference bridge. Complete original files and notices are
 * retained in cpumask_next_wrap_v1_locked; copied regions below are unchanged.
 */
// SPDX-License-Identifier: GPL-2.0-or-later
/* bit search implementation
 *
 * Copyright (C) 2004 Red Hat, Inc. All Rights Reserved.
 * Written by David Howells (dhowells@redhat.com)
 *
 * Copyright (C) 2008 IBM Corporation
 * 'find_last_bit' is written by Rusty Russell <rusty@rustcorp.com.au>
 * (Inspired by David Howell's find_next_bit implementation)
 *
 * Rewritten by Yury Norov <yury.norov@gmail.com> to decrease
 * size and improve performance, 2015.
 */


#if !defined(__GNUC__) || defined(__clang__) || !defined(__x86_64__) || defined(__ILP32__)
#error "This reference profile requires GNU C on LP64 x86-64"
#endif
#if defined(__CHECKER__) || defined(__ASSEMBLY__) || defined(__ASSEMBLER__) || defined(CONFIG_TRACE_BRANCH_PROFILING) || defined(CONFIG_DEBUG_PER_CPU_MAPS)
#error "Unsupported preprocessing profile"
#endif
#if !__has_attribute(__error__)
#error "Original compiletime assertion attribute is required"
#endif
#define CONFIG_64BIT 1
#define CONFIG_FORCE_NR_CPUS 1
_Static_assert(__CHAR_BIT__ == 8, "eight-bit byte required");
_Static_assert(sizeof(int) == 4 && (int)-1 < 0, "signed int32 required");
_Static_assert(sizeof(unsigned int) == 4 && (unsigned int)-1 > 0, "unsigned int32 required");
_Static_assert(sizeof(long) == 8 && sizeof(unsigned long) == 8, "LP64 long required");
_Static_assert(sizeof(void *) == 8 && sizeof(__SIZE_TYPE__) == 8, "LP64 pointer and size_t required");

/* Original include/linux/compiler_types.h bytes 398..426: paste-inner. */
#define ___PASTE(a, b) a##b

/* Original include/linux/compiler_types.h bytes 426..463: paste-outer. */
#define __PASTE(a, b) ___PASTE(a, b)

/* Original include/linux/compiler_types.h bytes 845..909: auto-fallback. */
#if __STDC_VERSION__ < 202311L
# define auto __auto_type
#endif

/* Original include/linux/compiler_types.h bytes 2534..2551: force-nonchecker. */
# define __force

/* Original include/linux/compiler_attributes.h bytes 2655..2737: always-inline. */
#define __always_inline                 inline __attribute__((__always_inline__))

/* Original include/linux/compiler_attributes.h bytes 3848..3915: attribute-const. */
#define __attribute_const__             __attribute__((__const__))

/* Original include/linux/compiler_attributes.h bytes 10606..10676: noreturn. */
#define __noreturn                      __attribute__((__noreturn__))

/* Original include/linux/compiler_attributes.h bytes 5783..5933: compiletime-error. */
#if __has_attribute(__error__)
# define __compiletime_error(msg)       __attribute__((__error__(msg)))
#else
# define __compiletime_error(msg)
#endif

/* Original include/linux/compiler_types.h bytes 21876..22676: compiletime-assert-impl. */
#ifdef __OPTIMIZE__
/*
 * #ifdef __OPTIMIZE__ is only a good approximation; for instance "make
 * CFLAGS_foo.o=-Og" defines __OPTIMIZE__, does not elide the conditional code
 * and can break compilation with wrong error message(s). Combine with
 * -U__OPTIMIZE__ when needed.
 */
# define __compiletime_assert(condition, msg, prefix, suffix)		\
	do {								\
		/*							\
		 * __noreturn is needed to give the compiler enough	\
		 * information to avoid certain possibly-uninitialized	\
		 * warnings (regardless of the build failing).		\
		 */							\
		__noreturn extern void prefix ## suffix(void)		\
			__compiletime_error(msg);			\
		if (!(condition))					\
			prefix ## suffix();				\
	} while (0)
#else
# define __compiletime_assert(condition, msg, prefix, suffix) ((void)(condition))
#endif

/* Original include/linux/compiler_types.h bytes 22677..22793: compiletime-assert-forward. */
#define _compiletime_assert(condition, msg, prefix, suffix) \
	__compiletime_assert(condition, msg, prefix, suffix)

/* Original include/linux/compiler_types.h bytes 23172..23290: compiletime-assert. */
#define compiletime_assert(condition, msg) \
	_compiletime_assert(condition, msg, __compiletime_assert_, __COUNTER__)

/* Original include/linux/compiler.h bytes 2138..2186: unlikely-nontrace. */
# define unlikely(x)	__builtin_expect(!!(x), 0)

/* Original include/linux/compiler.h bytes 5217..5327: unique-id. */
#define __UNIQUE_ID(name)					\
	__PASTE(__UNIQUE_ID_,					\
	__PASTE(name,						\
	__PASTE(_, __COUNTER__)))

/* Original include/linux/compiler.h bytes 6626..6722: build-bug-zero-nonchecker. */
#define __BUILD_BUG_ON_ZERO_MSG(e, msg, ...) ((int)sizeof(struct {_Static_assert(!(e), msg);}))

/* Original include/linux/compiler.h bytes 11691..11790: is-constexpr. */
#define __is_constexpr(x) \
	(sizeof(int) == sizeof(*(8 ? ((void *)((long)(x) * 0l)) : (int *)8)))

/* Original include/linux/compiler.h bytes 11909..11971: is-signed-type. */
#define is_signed_type(type) (((type)(-1)) < (__force type)1)

/* Original include/linux/compiler.h bytes 12287..12347: statically-true. */
#define statically_true(x) (__builtin_constant_p(x) && (x))

/* Original include/linux/compiler.h bytes 13035..13108: const-true. */
#define const_true(x) __builtin_choose_expr(__is_constexpr(x), x, false)

/* Original include/linux/stddef.h bytes 158..190: bool-values. */
enum {
	false	= 0,
	true	= 1
};

/* Original include/linux/build_bug.h bytes 494..588: build-bug-zero. */
#define BUILD_BUG_ON_ZERO(e, ...) \
	__BUILD_BUG_ON_ZERO_MSG(e, ##__VA_ARGS__, #e " is true")

/* Original include/linux/build_bug.h bytes 1340..1409: build-bug-message. */
#define BUILD_BUG_ON_MSG(cond, msg) compiletime_assert(!(cond), msg)

/* Original include/linux/overflow.h bytes 1272..1359: type-half-max. */
#define __type_half_max(type) ((type)1 << (8*sizeof(type) - 1 - is_signed_type(type)))

/* Original include/linux/overflow.h bytes 1359..1434: type-max-impl. */
#define __type_max(T) ((T)((__type_half_max(T) - 1) + __type_half_max(T)))

/* Original include/linux/overflow.h bytes 1434..1476: type-max. */
#define type_max(t)	__type_max(typeof(t))

/* Original include/linux/bits.h bytes 358..383: bits-per-byte. */
#define BITS_PER_BYTE		8

/* Original include/linux/bits.h bytes 383..442: bits-per-type. */
#define BITS_PER_TYPE(type)	(sizeof(type) * BITS_PER_BYTE)

/* Original include/linux/bits.h bytes 1006..1081: genmask-check. */
#define GENMASK_INPUT_CHECK(h, l) BUILD_BUG_ON_ZERO(const_true((l) > (h)))

/* Original include/linux/bits.h bytes 1502..1663: genmask-type. */
#define GENMASK_TYPE(t, h, l)					\
	((t)(GENMASK_INPUT_CHECK(h, l) +			\
	     (type_max(t) << (l) &				\
	      type_max(t) >> (BITS_PER_TYPE(t) - 1 - (h)))))

/* Original include/linux/bits.h bytes 1664..1721: genmask. */
#define GENMASK(h, l)		GENMASK_TYPE(unsigned long, h, l)

/* Original arch/x86/include/uapi/asm/bitsperlong.h bytes 128..244: x86-word-size. */
#if defined(__x86_64__) && !defined(__ILP32__)
# define __BITS_PER_LONG 64
#else
# define __BITS_PER_LONG 32
#endif

/* Original include/asm-generic/bitsperlong.h bytes 156..258: word-size. */
#ifdef CONFIG_64BIT
#define BITS_PER_LONG 64
#else
#define BITS_PER_LONG 32
#endif /* CONFIG_64BIT */

/* Original include/asm-generic/bitsperlong.h bytes 1315..1424: small-const-nbits. */
#define small_const_nbits(nbits) \
	(__builtin_constant_p(nbits) && (nbits) <= BITS_PER_LONG && (nbits) > 0)

/* Original include/uapi/linux/const.h bytes 1495..1555: div-round-up. */
#define __KERNEL_DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))

/* Original include/linux/bitops.h bytes 197..270: bits-to-longs. */
#define BITS_TO_LONGS(nr)	__KERNEL_DIV_ROUND_UP(nr, BITS_PER_TYPE(long))

/* Original include/linux/types.h bytes 139..216: declare-bitmap. */
#define DECLARE_BITMAP(name,bits) \
	unsigned long name[BITS_TO_LONGS(bits)]

/* Original include/linux/bitmap.h bytes 11140..11220: first-word-mask. */
#define BITMAP_FIRST_WORD_MASK(start) (~0UL << ((start) & (BITS_PER_LONG - 1)))

/* Original include/linux/minmax.h bytes 1831..1939: sign-use. */
#define __sign_use(ux) (is_signed_type(typeof(ux)) ? \
	(2 + __is_nonneg(ux)) : (1 + 2 * (sizeof(ux) < 4)))

/* Original include/linux/minmax.h bytes 2638..2871: is-nonnegative. */
#if __SIZEOF_POINTER__ == __SIZEOF_LONG_LONG__
#define __is_nonneg(ux) statically_true((long long)(ux) >= 0)
#else
#define __is_nonneg(ux) statically_true( \
	(typeof(__builtin_choose_expr(sizeof(ux) > 4, 1LL, 1L)))(ux) >= 0)
#endif

/* Original include/linux/minmax.h bytes 2872..2936: types-ok. */
#define __types_ok(ux, uy) \
	(__sign_use(ux) & __sign_use(uy))

/* Original include/linux/minmax.h bytes 3024..3047: compare-min-op. */
#define __cmp_op_min <

/* Original include/linux/minmax.h bytes 3071..3131: compare. */
#define __cmp(op, x, y)	((x) __cmp_op_##op (y) ? (x) : (y))

/* Original include/linux/minmax.h bytes 3348..3540: careful-compare-once. */
#define __careful_cmp_once(op, x, y, ux, uy) ({		\
	auto ux = (x); auto uy = (y);			\
	BUILD_BUG_ON_MSG(!__types_ok(ux, uy),		\
		#op"("#x", "#y") signedness error");	\
	__cmp(op, ux, uy); })

/* Original include/linux/minmax.h bytes 3541..3639: careful-compare. */
#define __careful_cmp(op, x, y) \
	__careful_cmp_once(op, x, y, __UNIQUE_ID(x_), __UNIQUE_ID(y_))

/* Original include/linux/minmax.h bytes 3757..3800: minimum. */
#define min(x, y)	__careful_cmp(min, x, y)

/* Original include/asm-generic/bitops/__ffs.h bytes 290..778: generic-ffs. */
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

/* Original include/asm-generic/bitops/__ffs.h bytes 779..852: ffs-alias. */
#ifndef __HAVE_ARCH___FFS
#define __ffs(word) generic___ffs(word)
#endif

/* Original lib/find_bit.c bytes 903..1256: find-first-macro. */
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

/* Original lib/find_bit.c bytes 1567..2142: find-next-macro. */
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

/* Original lib/find_bit.c bytes 2827..2960: find-first-body. */
unsigned long _find_first_bit(const unsigned long *addr, unsigned long size)
{
	return FIND_FIRST_BIT(addr[idx], /* nop */, size);
}

/* Original lib/find_bit.c bytes 4272..4433: find-next-body. */
unsigned long _find_next_bit(const unsigned long *addr, unsigned long nbits, unsigned long start)
{
	return FIND_NEXT_BIT(addr[idx], /* nop */, nbits, start);
}

/* Original include/linux/find.h bytes 6381..6644: find-first-inline. */
static __always_inline
unsigned long find_first_bit(const unsigned long *addr, unsigned long size)
{
	if (small_const_nbits(size)) {
		unsigned long val = *addr & GENMASK(size - 1, 0);

		return val ? __ffs(val) : size;
	}

	return _find_first_bit(addr, size);
}

/* Original include/linux/find.h bytes 2598..2957: find-next-inline. */
static __always_inline
unsigned long find_next_bit(const unsigned long *addr, unsigned long size,
			    unsigned long offset)
{
	if (small_const_nbits(size)) {
		unsigned long val;

		if (unlikely(offset >= size))
			return size;

		val = *addr & GENMASK(size - 1, offset);
		return val ? __ffs(val) : size;
	}

	return _find_next_bit(addr, size, offset);
}

/* Original include/linux/find.h bytes 13308..13618: find-next-wrap. */
static __always_inline
unsigned long find_next_bit_wrap(const unsigned long *addr,
					unsigned long size, unsigned long offset)
{
	unsigned long bit = find_next_bit(addr, size, offset);

	if (bit < size || offset == 0)
		return bit;

	bit = find_first_bit(addr, offset);
	return bit < offset ? bit : size;
}

/* Fixed original configuration NR_CPUS=64. */
#define CONFIG_NR_CPUS 64
#define cpumask cpumask_nr64
#define cpumask_t cpumask_t_nr64
#define cpu_max_bits_warn cpu_max_bits_warn_nr64
#define cpumask_check cpumask_check_nr64
#define cpumask_next_wrap cpumask_next_wrap_nr64

/* Original include/linux/threads.h bytes 509..541: nr-cpus. */
#define NR_CPUS		CONFIG_NR_CPUS

/* Original include/linux/cpumask_types.h bytes 215..284: cpumask-type. */
typedef struct cpumask { DECLARE_BITMAP(bits, NR_CPUS); } cpumask_t;

/* Original include/linux/cpumask_types.h bytes 481..525: cpumask-bits. */
#define cpumask_bits(maskp) ((maskp)->bits)

/* Original include/linux/cpumask.h bytes 780..920: nr-cpu-ids. */
#if (NR_CPUS == 1) || defined(CONFIG_FORCE_NR_CPUS)
#define nr_cpu_ids ((unsigned int)NR_CPUS)
#else
extern unsigned int nr_cpu_ids;
#endif

/* Original include/linux/cpumask.h bytes 2243..2597: small-cpumask-bits. */
#if NR_CPUS <= BITS_PER_LONG
  #define small_cpumask_bits ((unsigned int)NR_CPUS)
  #define large_cpumask_bits ((unsigned int)NR_CPUS)
#elif NR_CPUS <= 4*BITS_PER_LONG
  #define small_cpumask_bits nr_cpu_ids
  #define large_cpumask_bits ((unsigned int)NR_CPUS)
#else
  #define small_cpumask_bits nr_cpu_ids
  #define large_cpumask_bits nr_cpu_ids
#endif

/* Original include/linux/cpumask.h bytes 5214..5401: cpu-max-bits-warn. */
static __always_inline void cpu_max_bits_warn(unsigned int cpu, unsigned int bits)
{
#ifdef CONFIG_DEBUG_PER_CPU_MAPS
	WARN_ON_ONCE(cpu >= bits);
#endif /* CONFIG_DEBUG_PER_CPU_MAPS */
}

/* Original include/linux/cpumask.h bytes 5451..5581: cpumask-check. */
static __always_inline unsigned int cpumask_check(unsigned int cpu)
{
	cpu_max_bits_warn(cpu, small_cpumask_bits);
	return cpu;
}

/* Original include/linux/cpumask.h bytes 11558..11789: cpumask-next-wrap. */
static __always_inline
unsigned int cpumask_next_wrap(int n, const struct cpumask *src)
{
	/* -1 is a legal arg here. */
	if (n != -1)
		cpumask_check(n);
	return find_next_bit_wrap(cpumask_bits(src), small_cpumask_bits, n + 1);
}

_Static_assert(small_cpumask_bits == 64, "Original small_cpumask_bits differs");
_Static_assert(nr_cpu_ids == 64, "CONFIG_FORCE_NR_CPUS is required");
_Static_assert(sizeof(struct cpumask) == 8, "Original struct extent differs");
_Static_assert(sizeof(((struct cpumask *)0)->bits) == 8, "Original array extent differs");
_Static_assert(__alignof__(struct cpumask) == 8, "Original mask alignment differs");
_Static_assert(__builtin_offsetof(struct cpumask, bits) == 0, "Original bits offset differs");
_Static_assert(__builtin_types_compatible_p(typeof(&cpumask_next_wrap),
    unsigned int (*)(int, const struct cpumask *)), "Original C function type differs");
__attribute__((visibility("default")))
unsigned int oracle_cpumask_next_wrap_nr64(int n, const struct cpumask *src)
{
    return cpumask_next_wrap(n, src);
}
#undef cpumask_next_wrap
#undef cpumask_check
#undef cpu_max_bits_warn
#undef cpumask_t
#undef cpumask
#undef cpumask_bits
#undef small_cpumask_bits
#undef large_cpumask_bits
#undef nr_cpu_ids
#undef NR_CPUS
#undef CONFIG_NR_CPUS

/* Fixed original configuration NR_CPUS=65. */
#define CONFIG_NR_CPUS 65
#define cpumask cpumask_nr65
#define cpumask_t cpumask_t_nr65
#define cpu_max_bits_warn cpu_max_bits_warn_nr65
#define cpumask_check cpumask_check_nr65
#define cpumask_next_wrap cpumask_next_wrap_nr65

/* Original include/linux/threads.h bytes 509..541: nr-cpus. */
#define NR_CPUS		CONFIG_NR_CPUS

/* Original include/linux/cpumask_types.h bytes 215..284: cpumask-type. */
typedef struct cpumask { DECLARE_BITMAP(bits, NR_CPUS); } cpumask_t;

/* Original include/linux/cpumask_types.h bytes 481..525: cpumask-bits. */
#define cpumask_bits(maskp) ((maskp)->bits)

/* Original include/linux/cpumask.h bytes 780..920: nr-cpu-ids. */
#if (NR_CPUS == 1) || defined(CONFIG_FORCE_NR_CPUS)
#define nr_cpu_ids ((unsigned int)NR_CPUS)
#else
extern unsigned int nr_cpu_ids;
#endif

/* Original include/linux/cpumask.h bytes 2243..2597: small-cpumask-bits. */
#if NR_CPUS <= BITS_PER_LONG
  #define small_cpumask_bits ((unsigned int)NR_CPUS)
  #define large_cpumask_bits ((unsigned int)NR_CPUS)
#elif NR_CPUS <= 4*BITS_PER_LONG
  #define small_cpumask_bits nr_cpu_ids
  #define large_cpumask_bits ((unsigned int)NR_CPUS)
#else
  #define small_cpumask_bits nr_cpu_ids
  #define large_cpumask_bits nr_cpu_ids
#endif

/* Original include/linux/cpumask.h bytes 5214..5401: cpu-max-bits-warn. */
static __always_inline void cpu_max_bits_warn(unsigned int cpu, unsigned int bits)
{
#ifdef CONFIG_DEBUG_PER_CPU_MAPS
	WARN_ON_ONCE(cpu >= bits);
#endif /* CONFIG_DEBUG_PER_CPU_MAPS */
}

/* Original include/linux/cpumask.h bytes 5451..5581: cpumask-check. */
static __always_inline unsigned int cpumask_check(unsigned int cpu)
{
	cpu_max_bits_warn(cpu, small_cpumask_bits);
	return cpu;
}

/* Original include/linux/cpumask.h bytes 11558..11789: cpumask-next-wrap. */
static __always_inline
unsigned int cpumask_next_wrap(int n, const struct cpumask *src)
{
	/* -1 is a legal arg here. */
	if (n != -1)
		cpumask_check(n);
	return find_next_bit_wrap(cpumask_bits(src), small_cpumask_bits, n + 1);
}

_Static_assert(small_cpumask_bits == 65, "Original small_cpumask_bits differs");
_Static_assert(nr_cpu_ids == 65, "CONFIG_FORCE_NR_CPUS is required");
_Static_assert(sizeof(struct cpumask) == 16, "Original struct extent differs");
_Static_assert(sizeof(((struct cpumask *)0)->bits) == 16, "Original array extent differs");
_Static_assert(__alignof__(struct cpumask) == 8, "Original mask alignment differs");
_Static_assert(__builtin_offsetof(struct cpumask, bits) == 0, "Original bits offset differs");
_Static_assert(__builtin_types_compatible_p(typeof(&cpumask_next_wrap),
    unsigned int (*)(int, const struct cpumask *)), "Original C function type differs");
__attribute__((visibility("default")))
unsigned int oracle_cpumask_next_wrap_nr65(int n, const struct cpumask *src)
{
    return cpumask_next_wrap(n, src);
}
#undef cpumask_next_wrap
#undef cpumask_check
#undef cpu_max_bits_warn
#undef cpumask_t
#undef cpumask
#undef cpumask_bits
#undef small_cpumask_bits
#undef large_cpumask_bits
#undef nr_cpu_ids
#undef NR_CPUS
#undef CONFIG_NR_CPUS
