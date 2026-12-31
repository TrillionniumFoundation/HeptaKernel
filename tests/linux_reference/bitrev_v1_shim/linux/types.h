/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_BITREV_HOST_TYPES_H
#define HEPTAKERNEL_BITREV_HOST_TYPES_H
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
#define __always_inline inline __attribute__((always_inline))
#define __attribute_const__ __attribute__((const))
#define swab32(x) __builtin_bswap32((u32)(x))
_Static_assert(__CHAR_BIT__ == 8 && sizeof(u8) == 1 && sizeof(u16) == 2 && sizeof(u32) == 4 && sizeof(u64) == 8, "Host integer widths");
#endif
