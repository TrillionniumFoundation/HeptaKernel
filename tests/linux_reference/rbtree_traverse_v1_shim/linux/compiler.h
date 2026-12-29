/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_RB_HOST_COMPILER_H
#define HEPTA_RB_HOST_COMPILER_H
#define __always_inline inline __attribute__((always_inline))
#define likely(x) __builtin_expect(!!(x),1)
#define unlikely(x) __builtin_expect(!!(x),0)
#define READ_ONCE(x) (*(volatile __typeof__(x) *)&(x))
#define WRITE_ONCE(x,v) (READ_ONCE(x)=(v))
#ifndef __cplusplus
typedef _Bool bool;
#define true 1
#define false 0
#endif
#endif
