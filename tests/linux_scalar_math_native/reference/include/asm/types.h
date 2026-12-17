/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef SCALAR_MATH_REFERENCE_ASM_TYPES_H
#define SCALAR_MATH_REFERENCE_ASM_TYPES_H
#include <limits.h>
#define BITS_PER_LONG 64
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
_Static_assert(CHAR_BIT == 8 && sizeof(unsigned long) == 8, "LP64 reference only");
#endif
