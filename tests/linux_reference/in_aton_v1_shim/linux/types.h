/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Hosted type environment only; no replacement conversion implementation. */
#ifndef HEPTAKERNEL_IN_ATON_V1_HOST_TYPES_H
#define HEPTAKERNEL_IN_ATON_V1_HOST_TYPES_H
#if !defined(__GNUC__) || !defined(__x86_64__)
#error "This reference requires the declared GNU-compatible x86_64 compiler target"
#endif
#if !defined(__CHAR_BIT__) || __CHAR_BIT__ != 8
#error "The fixed original contract requires eight-bit bytes"
#endif
#if !defined(__BYTE_ORDER__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "The fixed original byteorder contract is little endian"
#endif
typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef __u32 __be32;
/* Sparse's force cast annotation has no hosted runtime operation. */
#define __force
_Static_assert(sizeof(__u8) * __CHAR_BIT__ == 8, "__u8 width");
_Static_assert(sizeof(__u16) * __CHAR_BIT__ == 16, "__u16 width");
_Static_assert(sizeof(__u32) * __CHAR_BIT__ == 32, "__u32 width");
_Static_assert(sizeof(__u64) * __CHAR_BIT__ == 64, "__u64 width");
_Static_assert(sizeof(unsigned int) * __CHAR_BIT__ == 32, "unsigned int width");
_Static_assert(sizeof(int) * __CHAR_BIT__ == 32, "int width");
_Static_assert(sizeof(unsigned long) * __CHAR_BIT__ == 64, "LP64 unsigned long");
_Static_assert(sizeof(void *) * __CHAR_BIT__ == 64, "64-bit pointer ABI");
_Static_assert(sizeof(__be32) == sizeof(__u32), "__be32 representation");
_Static_assert((char)0x80 == -128 && (char)0xff == -1, "signed plain char");
_Static_assert((__u32)-1 == 4294967295U, "unsigned 32-bit arithmetic");
#endif
