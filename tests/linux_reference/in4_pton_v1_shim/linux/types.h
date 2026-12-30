/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HEPTA_IN4_PTON_TYPES_H
#define HEPTA_IN4_PTON_TYPES_H
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned long __kernel_size_t;
typedef __kernel_size_t size_t;
typedef unsigned long uintptr_t;
#define NULL ((void *)0)
_Static_assert(__CHAR_BIT__ == 8, "Eight-bit bytes required");
_Static_assert(sizeof(int) == 4 && __INT_MAX__ == 2147483647, "32-bit int required");
_Static_assert(sizeof(long) == 8, "LP64 long required");
_Static_assert(sizeof(void *) == 8 && sizeof(uintptr_t) == 8, "64-bit pointer and address-integer widths required");
_Static_assert(sizeof(size_t) == 8, "64-bit size_t required");
_Static_assert(sizeof(u8) == 1 && sizeof(u32) == 4 && sizeof(u64) == 8, "Exact scalar widths required");
_Static_assert((char)255 == -1 && (signed char)128 == -128, "Signed two's-complement plain char required");
_Static_assert((int)0xffffffffU == -1 && (int)0x80000000U == (-2147483647 - 1), "Two's-complement int conversion required");
_Static_assert((size_t)-1 == (u64)-1, "Full-width unsigned address/count representation required");
#endif
