/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_CMDLINE_HELPERS_LIMITS_H
#define HEPTA_CMDLINE_HELPERS_LIMITS_H
#include <linux/types.h>
#define INT_MAX __INT_MAX__
#define INT_MIN (-INT_MAX - 1)
#define UINT_MAX (~0U)
#define LONG_MAX __LONG_MAX__
#define LONG_MIN (-LONG_MAX - 1L)
#define ULONG_MAX (~0UL)
#define LLONG_MAX __LONG_LONG_MAX__
#define LLONG_MIN (-LLONG_MAX - 1LL)
#define ULLONG_MAX (~0ULL)
#define SIZE_MAX ((size_t)~(size_t)0)
_Static_assert(INT_MAX == 2147483647 && ULLONG_MAX == 18446744073709551615ULL, "Required limits");
#endif
