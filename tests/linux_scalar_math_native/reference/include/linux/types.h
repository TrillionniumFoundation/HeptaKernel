/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCALAR_MATH_REFERENCE_LINUX_TYPES_H
#define SCALAR_MATH_REFERENCE_LINUX_TYPES_H
#include <asm/types.h>
typedef unsigned int u32;
typedef unsigned long long u64;
_Static_assert(sizeof(u32) == 4 && sizeof(u64) == 8, "Linux LL64 integer typedef widths");
#endif
