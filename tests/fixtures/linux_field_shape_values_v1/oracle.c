// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdlib.h>
typedef uint64_t u64;
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define __compiletime_error(msg) __attribute__((error(msg)))
#include "macros.inc"
#ifndef BAD_MASK
#ifndef ZERO_DIV
#include "literal_cases.inc"
#else
int main(void){volatile u64 x=field_mask(0);return (int)x;}
#endif
#else
u64 test(void){return field_multiplier(BAD_MASK);}
#endif
