/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_CMDLINE_HELPERS_TYPES_H
#define HEPTA_CMDLINE_HELPERS_TYPES_H
typedef unsigned char u8;
typedef signed char s8;
typedef unsigned short u16;
typedef signed short s16;
typedef unsigned int u32;
typedef signed int s32;
typedef unsigned long long u64;
typedef signed long long s64;
typedef __SIZE_TYPE__ size_t;
typedef __PTRDIFF_TYPE__ ssize_t;
typedef _Bool bool;
#define true 1
#define false 0
#define NULL ((void *)0)
#define __user
_Static_assert(__CHAR_BIT__ == 8, "Eight-bit bytes required");
_Static_assert(sizeof(u8) == 1 && sizeof(u16) == 2 && sizeof(u32) == 4 && sizeof(u64) == 8, "Fixed unsigned widths");
_Static_assert(sizeof(s8) == 1 && sizeof(s16) == 2 && sizeof(s32) == 4 && sizeof(s64) == 8, "Fixed signed widths");
_Static_assert(sizeof(int) == 4 && sizeof(long) == 8 && sizeof(long long) == 8, "LP64 required");
_Static_assert(sizeof(void *) == 8 && sizeof(size_t) == 8 && sizeof(ssize_t) == 8, "LP64 address carrier");
#endif
