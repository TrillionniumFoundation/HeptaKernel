/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_STRING_TOKEN_TYPES_H
#define HEPTA_STRING_TOKEN_TYPES_H
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned long size_t;
typedef unsigned long uintptr_t;
#define NULL ((void *)0)
_Static_assert(__CHAR_BIT__ == 8, "Eight-bit bytes required");
_Static_assert(sizeof(int) == 4, "32-bit int required");
_Static_assert(sizeof(long) == 8, "LP64 long required");
_Static_assert(sizeof(void *) == 8, "64-bit pointers required");
_Static_assert(sizeof(size_t) == 8, "64-bit size_t required");
_Static_assert(sizeof(uintptr_t) == sizeof(void *), "Pointer-width address integer required");
_Static_assert(sizeof(u8) == 1 && sizeof(u32) == 4 && sizeof(u64) == 8, "Fixed scalar widths required");
_Static_assert((char)255 > 0, "Explicit unsigned plain char required");
_Static_assert((size_t)-1 == (u64)-1, "Full u64 count conversion required");
#endif
