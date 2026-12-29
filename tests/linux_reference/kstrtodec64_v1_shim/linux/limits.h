/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_DEC64_LIMITS_H
#define HEPTAKERNEL_DEC64_LIMITS_H
#include <linux/types.h>
#define INT_MAX __INT_MAX__
#define UINT_MAX (~0U)
#define LLONG_MAX __LONG_LONG_MAX__
#define LLONG_MIN (-LLONG_MAX-1LL)
#define ULLONG_MAX (~0ULL)
#define SIZE_MAX (~(size_t)0)
#define SSIZE_MAX ((size_t)SIZE_MAX>>1)
#endif
