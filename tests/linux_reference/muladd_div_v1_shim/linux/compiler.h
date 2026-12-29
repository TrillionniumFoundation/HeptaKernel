/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_MULADD_COMPILER_H
#define HEPTAKERNEL_MULADD_COMPILER_H
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define likely(value) __builtin_expect(!!(value),1)
#define unlikely(value) __builtin_expect(!!(value),0)
/* An empty compiler barrier preserves the original local zero-path contract. */
#define OPTIMIZER_HIDE_VAR(value) __asm__("" : "+g"(value))
#endif
