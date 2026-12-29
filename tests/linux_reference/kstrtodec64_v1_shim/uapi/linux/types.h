/* SPDX-License-Identifier: GPL-2.0-only */
/* Explicit LP64 host typedef support for the unchanged original types header. */
#ifndef HEPTAKERNEL_DEC64_UAPI_TYPES_H
#define HEPTAKERNEL_DEC64_UAPI_TYPES_H
#define __bitwise
#define __user
#define __rcu
#define __aligned(x) __attribute__((aligned(x)))
#define BITS_PER_LONG 64
typedef signed char __s8;
typedef unsigned char __u8;
typedef short __s16;
typedef unsigned short __u16;
typedef int __s32;
typedef unsigned int __u32;
typedef long long __s64;
typedef unsigned long long __u64;
typedef __s8 s8;
typedef __u8 u8;
typedef __s16 s16;
typedef __u16 u16;
typedef __s32 s32;
typedef __u32 u32;
typedef __s64 s64;
typedef __u64 u64;
#ifdef __SIZEOF_INT128__
typedef __int128 __s128;
typedef unsigned __int128 __u128;
#endif
typedef unsigned long __kernel_ulong_t;
typedef long __kernel_long_t;
typedef struct { unsigned long fds_bits[16]; } __kernel_fd_set;
typedef unsigned int __kernel_mode_t;
typedef long __kernel_off_t;
typedef int __kernel_pid_t;
typedef int __kernel_daddr_t;
typedef int __kernel_key_t;
typedef long __kernel_suseconds_t;
typedef int __kernel_timer_t;
typedef int __kernel_clockid_t;
typedef int __kernel_mqd_t;
typedef unsigned int __kernel_uid32_t;
typedef unsigned int __kernel_gid32_t;
typedef unsigned short __kernel_uid16_t;
typedef unsigned short __kernel_gid16_t;
typedef long long __kernel_loff_t;
typedef unsigned long long __kernel_uoff_t;
typedef unsigned long __kernel_size_t;
typedef long __kernel_ssize_t;
typedef long __kernel_ptrdiff_t;
typedef long __kernel_clock_t;
typedef char *__kernel_caddr_t;
#define __aligned_u64 __u64 __attribute__((aligned(8)))
#define __aligned_s64 __s64 __attribute__((aligned(8)))
#define __aligned_be64 __u64 __attribute__((aligned(8)))
#define __aligned_le64 __u64 __attribute__((aligned(8)))
#endif
