/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_DEC64_COMPILER_H
#define HEPTAKERNEL_DEC64_COMPILER_H
#include <linux/types.h>
#define true 1
#define false 0
#define noinline __attribute__((noinline))
#define __always_inline inline __attribute__((always_inline))
#define __must_check __attribute__((warn_unused_result))
#define likely(x) __builtin_expect(!!(x),1)
#define unlikely(x) __builtin_expect(!!(x),0)
#define is_signed_type(type) (((type)(-1))<(type)1)
#define is_unsigned_type(type) (!is_signed_type(type))
#define __same_type(a,b) __builtin_types_compatible_p(typeof(a),typeof(b))
#define __is_constexpr(x) __builtin_constant_p(x)
#ifndef __has_builtin
#define __has_builtin(x) 0
#endif
#ifndef NULL
#define NULL ((void *)0)
#endif
#endif
