/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCALAR_MATH_REFERENCE_KERNEL_H
#define SCALAR_MATH_REFERENCE_KERNEL_H
#include <linux/bitops.h>
#define DEFINE_STATIC_KEY_TRUE(name) static const int name __attribute__((unused)) = 1
#define static_branch_likely(pointer) (*(pointer))
#define swap(a, b) do { unsigned long scalar_math_swap = (a); (a) = (b); (b) = scalar_math_swap; } while (0)
#endif
