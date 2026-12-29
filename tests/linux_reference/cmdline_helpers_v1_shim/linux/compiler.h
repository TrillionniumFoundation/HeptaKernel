/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_CMDLINE_HELPERS_COMPILER_H
#define HEPTA_CMDLINE_HELPERS_COMPILER_H
#include <linux/types.h>
#define __always_inline inline __attribute__((always_inline))
#define __must_check __attribute__((warn_unused_result))
#define noinline __attribute__((noinline))
#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define fallthrough __attribute__((fallthrough))
#ifndef __has_builtin
#define __has_builtin(x) 0
#endif
#endif
