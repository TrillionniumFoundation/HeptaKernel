// SPDX-License-Identifier: LGPL-2.0+
/*
 * Copyright (C) 1993, 1994, 1995, 1996, 1997 Free Software Foundation, Inc.
 * This file is part of the GNU C Library.
 * Contributed by Paul Eggert (eggert@twinsun.com).
 *
 * The GNU C Library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Library General Public License as
 * published by the Free Software Foundation; either version 2 of the
 * License, or (at your option) any later version.
 *
 * The GNU C Library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Library General Public License for more details.
 *
 * You should have received a copy of the GNU Library General Public
 * License along with the GNU C Library; see the file COPYING.LIB.  If not,
 * write to the Free Software Foundation, Inc., 59 Temple Place - Suite 330,
 * Boston, MA 02111-1307, USA.
 */

/*
 * Converts the calendar time to broken-down time representation
 *
 * 2009-7-14:
 *   Moved from glibc-2.6 to kernel by Zhaolei<zhaolei@cn.fujitsu.com>
 * 2021-06-02:
 *   Reimplemented by Cassio Neri <cassio.neri@gmail.com>
 */

/* Isolated exact-region LP64 reference preparation; no target has run. */
#if !defined(__GNUC__) || !defined(__x86_64__) || !defined(__LP64__)
#error This reference requires GNU x86-64 LP64
#endif
#if __CHAR_BIT__ != 8 || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error This reference requires eight-bit bytes and little-endian storage
#endif
#define CONFIG_64BIT 1

/* exact upstream region: __u16 */
typedef unsigned short __u16;

/* exact upstream region: __s32 */
typedef __signed__ int __s32;

/* exact upstream region: __u32 */
typedef unsigned int __u32;

/* exact upstream region: __s64 */
__extension__ typedef __signed__ long long __s64;

/* exact upstream region: __u64 */
__extension__ typedef unsigned long long __u64;

/* exact upstream region: u16 */
typedef __u16 u16;

/* exact upstream region: s32 */
typedef __s32 s32;

/* exact upstream region: u32 */
typedef __u32 u32;

/* exact upstream region: s64 */
typedef __s64 s64;

/* exact upstream region: u64 */
typedef __u64 u64;

/* exact upstream region: bool */
typedef _Bool			bool;

/* exact upstream region: time64_t */
typedef __s64 time64_t;

/* exact upstream region: BITS_PER_LONG_64 */
#define BITS_PER_LONG 64

/* exact upstream region: upper_32_bits */
#define upper_32_bits(n) ((u32)(((n) >> 16) >> 16))

/* exact upstream region: lower_32_bits */
#define lower_32_bits(n) ((u32)((n) & 0xffffffff))

/* exact upstream region: struct_tm */
struct tm {
	/*
	 * the number of seconds after the minute, normally in the range
	 * 0 to 59, but can be up to 60 to allow for leap seconds
	 */
	int tm_sec;
	/* the number of minutes after the hour, in the range 0 to 59*/
	int tm_min;
	/* the number of hours past midnight, in the range 0 to 23 */
	int tm_hour;
	/* the day of the month, in the range 1 to 31 */
	int tm_mday;
	/* the number of months since January, in the range 0 to 11 */
	int tm_mon;
	/* the number of years since 1900 */
	long tm_year;
	/* the number of days since Sunday, in the range 0 to 6 */
	int tm_wday;
	/* the number of days since January 1, in the range 0 to 365 */
	int tm_yday;
};

/* exact upstream region: div_s64_rem */
static inline s64 div_s64_rem(s64 dividend, s32 divisor, s32 *remainder)
{
	*remainder = dividend % divisor;
	return dividend / divisor;
}

/* exact upstream region: div64_u64_rem */
static inline u64 div64_u64_rem(u64 dividend, u64 divisor, u64 *remainder)
{
	*remainder = dividend % divisor;
	return dividend / divisor;
}

/* exact upstream region: SECS_PER_HOUR */
#define SECS_PER_HOUR	(60 * 60)

/* exact upstream region: SECS_PER_DAY */
#define SECS_PER_DAY	(SECS_PER_HOUR * 24)

/* exact upstream region: time64_to_tm */
void time64_to_tm(time64_t totalsecs, int offset, struct tm *result)
{
	u32 u32tmp, day_of_century, year_of_century, day_of_year, month, day;
	u64 u64tmp, udays, century, year;
	bool is_Jan_or_Feb, is_leap_year;
	long days, rem;
	int remainder;

	days = div_s64_rem(totalsecs, SECS_PER_DAY, &remainder);
	rem = remainder;
	rem += offset;
	while (rem < 0) {
		rem += SECS_PER_DAY;
		--days;
	}
	while (rem >= SECS_PER_DAY) {
		rem -= SECS_PER_DAY;
		++days;
	}

	result->tm_hour = rem / SECS_PER_HOUR;
	rem %= SECS_PER_HOUR;
	result->tm_min = rem / 60;
	result->tm_sec = rem % 60;

	/* January 1, 1970 was a Thursday. */
	result->tm_wday = (4 + days) % 7;
	if (result->tm_wday < 0)
		result->tm_wday += 7;

	/*
	 * The following algorithm is, basically, Proposition 6.3 of Neri
	 * and Schneider [1]. In a few words: it works on the computational
	 * (fictitious) calendar where the year starts in March, month = 2
	 * (*), and finishes in February, month = 13. This calendar is
	 * mathematically convenient because the day of the year does not
	 * depend on whether the year is leap or not. For instance:
	 *
	 * March 1st		0-th day of the year;
	 * ...
	 * April 1st		31-st day of the year;
	 * ...
	 * January 1st		306-th day of the year; (Important!)
	 * ...
	 * February 28th	364-th day of the year;
	 * February 29th	365-th day of the year (if it exists).
	 *
	 * After having worked out the date in the computational calendar
	 * (using just arithmetics) it's easy to convert it to the
	 * corresponding date in the Gregorian calendar.
	 *
	 * [1] "Euclidean Affine Functions and Applications to Calendar
	 * Algorithms". https://arxiv.org/abs/2102.06959
	 *
	 * (*) The numbering of months follows tm more closely and thus,
	 * is slightly different from [1].
	 */

	udays	= ((u64) days) + 2305843009213814918ULL;

	u64tmp		= 4 * udays + 3;
	century		= div64_u64_rem(u64tmp, 146097, &u64tmp);
	day_of_century	= (u32) (u64tmp / 4);

	u32tmp		= 4 * day_of_century + 3;
	u64tmp		= 2939745ULL * u32tmp;
	year_of_century	= upper_32_bits(u64tmp);
	day_of_year	= lower_32_bits(u64tmp) / 2939745 / 4;

	year		= 100 * century + year_of_century;
	is_leap_year	= year_of_century ? !(year_of_century % 4) : !(century % 4);

	u32tmp		= 2141 * day_of_year + 132377;
	month		= u32tmp >> 16;
	day		= ((u16) u32tmp) / 2141;

	/*
	 * Recall that January 1st is the 306-th day of the year in the
	 * computational (not Gregorian) calendar.
	 */
	is_Jan_or_Feb	= day_of_year >= 306;

	/* Convert to the Gregorian calendar and adjust to Unix time. */
	year		= year + is_Jan_or_Feb - 6313183731940000ULL;
	month		= is_Jan_or_Feb ? month - 12 : month;
	day		= day + 1;
	day_of_year	+= is_Jan_or_Feb ? -306 : 31 + 28 + is_leap_year;

	/* Convert to tm's format. */
	result->tm_year = (long) (year - 1900);
	result->tm_mon  = (int) month;
	result->tm_mday = (int) day;
	result->tm_yday = (int) day_of_year;
}

_Static_assert(sizeof(s32) == 4 && sizeof(u32) == 4, "original 32-bit types");
_Static_assert(sizeof(s64) == 8 && sizeof(u64) == 8 && sizeof(time64_t) == 8, "original 64-bit types");
_Static_assert(sizeof(int) == 4 && sizeof(long) == 8 && sizeof(void *) == 8, "LP64 data model");
_Static_assert(sizeof(struct tm) == 40 && _Alignof(struct tm) == 8, "original tm layout");
_Static_assert(__builtin_offsetof(struct tm, tm_sec) == 0, "tm_sec");
_Static_assert(__builtin_offsetof(struct tm, tm_min) == 4, "tm_min");
_Static_assert(__builtin_offsetof(struct tm, tm_hour) == 8, "tm_hour");
_Static_assert(__builtin_offsetof(struct tm, tm_mday) == 12, "tm_mday");
_Static_assert(__builtin_offsetof(struct tm, tm_mon) == 16, "tm_mon");
_Static_assert(__builtin_offsetof(struct tm, tm_year) == 24, "tm_year and four-byte padding");
_Static_assert(__builtin_offsetof(struct tm, tm_wday) == 32, "tm_wday");
_Static_assert(__builtin_offsetof(struct tm, tm_yday) == 36, "tm_yday");
_Static_assert(BITS_PER_LONG == 64 && __LONG_MAX__ == 9223372036854775807L, "long profile");
_Static_assert((s64)(1ULL << 63) == (-9223372036854775807LL - 1), "GNU signed carrier");
__attribute__((visibility("default")))
void oracle_time64_to_tm(time64_t seconds, int offset, struct tm *result)
{
	time64_to_tm(seconds, offset, result);
}
