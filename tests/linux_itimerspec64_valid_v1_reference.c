/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Exact-region reference for Linux itimerspec64_valid.
 * Complete original files and source/TU byte maps are retained in the lock.
 * This is an isolated active-definition closure, not a whole-header build.
 * Prepared source only: no compiler, library load, or target call is claimed.
 */
#if !defined(__GNUC__) || !defined(__x86_64__) || !defined(__LP64__)
#error This reference requires GNU x86-64 LP64
#endif
#if __CHAR_BIT__ != 8 || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error This reference requires eight-bit bytes and little-endian storage
#endif

/* exact upstream region: __s64 */
__extension__ typedef __signed__ long long __s64;

/* exact upstream region: time64_t */
typedef __s64 time64_t;

/* exact upstream region: bool */
typedef _Bool			bool;

/* exact upstream region: false_true */
enum {
	false	= 0,
	true	= 1
};

/* exact upstream region: NSEC_PER_SEC */
#define NSEC_PER_SEC	1000000000L

/* exact upstream region: struct_timespec64 */
struct timespec64 {
	time64_t	tv_sec;			/* seconds */
	long		tv_nsec;		/* nanoseconds */
};

/* exact upstream region: struct_itimerspec64 */
struct itimerspec64 {
	struct timespec64 it_interval;
	struct timespec64 it_value;
};

/* exact upstream region: timespec64_valid */
static inline bool timespec64_valid(const struct timespec64 *ts)
{
	/* Dates before 1970 are bogus */
	if (ts->tv_sec < 0)
		return false;
	/* Can't have more nanoseconds then a second */
	if ((unsigned long)ts->tv_nsec >= NSEC_PER_SEC)
		return false;
	return true;
}

/* exact upstream region: itimerspec64_valid */
static inline bool itimerspec64_valid(const struct itimerspec64 *its)
{
	if (!timespec64_valid(&(its->it_interval)) ||
		!timespec64_valid(&(its->it_value)))
		return false;

	return true;
}

_Static_assert(sizeof(__s64) == 8 && sizeof(time64_t) == 8, "original signed64 types");
_Static_assert(sizeof(int) == 4 && sizeof(long) == 8 && sizeof(void *) == 8, "LP64 data model");
_Static_assert(sizeof(unsigned long) == 8 && __LONG_MAX__ == 9223372036854775807L, "unsigned-long cast width");
_Static_assert(sizeof(bool) == 1 && _Alignof(bool) == 1, "original GNU _Bool");
_Static_assert(__builtin_types_compatible_p(bool, _Bool), "genuine original boolean type");
_Static_assert(false == 0 && true == 1 && NSEC_PER_SEC == 1000000000L, "original constants");
_Static_assert((time64_t)(1ULL << 63) == (-9223372036854775807LL - 1), "GNU signed64 carrier");
_Static_assert((unsigned long)-1L == 18446744073709551615UL, "full-width unsigned nanoseconds");
_Static_assert(sizeof(struct timespec64) == 16 && _Alignof(struct timespec64) == 8, "original timespec64 layout");
_Static_assert(__builtin_offsetof(struct timespec64, tv_sec) == 0, "tv_sec offset");
_Static_assert(__builtin_offsetof(struct timespec64, tv_nsec) == 8, "tv_nsec offset");
_Static_assert(sizeof(struct itimerspec64) == 32 && _Alignof(struct itimerspec64) == 8, "original itimerspec64 layout");
_Static_assert(__builtin_offsetof(struct itimerspec64, it_interval) == 0, "it_interval offset");
_Static_assert(__builtin_offsetof(struct itimerspec64, it_value) == 16, "it_value offset");
_Static_assert(sizeof(struct itimerspec64) == 2 * sizeof(struct timespec64), "no intervening or trailing padding");
__attribute__((visibility("default")))
bool oracle_itimerspec64_valid(const struct itimerspec64 *its)
{
	return itimerspec64_valid(its);
}
_Static_assert(__builtin_types_compatible_p(__typeof__(&oracle_itimerspec64_valid),
	bool (*)(const struct itimerspec64 *)), "const pointer and genuine bool result");
