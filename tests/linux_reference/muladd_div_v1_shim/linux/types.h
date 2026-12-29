/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_MULADD_TYPES_H
#define HEPTAKERNEL_MULADD_TYPES_H
/* Closed host typedefs; the wrapper asserts every width used by the original. */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef signed char s8;
typedef signed short s16;
typedef signed int s32;
typedef signed long long s64;
typedef unsigned __int128 u128;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef signed int int32_t;
typedef signed long long int64_t;
typedef _Bool bool;
#define true 1
#define false 0
#ifndef BITS_PER_LONG
#define BITS_PER_LONG 64
#elif BITS_PER_LONG != 64
#error "Only the LP64 original branch is qualified"
#endif
#ifndef CONFIG_ARCH_SUPPORTS_INT128
#define CONFIG_ARCH_SUPPORTS_INT128 1
#elif CONFIG_ARCH_SUPPORTS_INT128 != 1
#error "The original native-int128 header branch is required"
#endif
#endif
