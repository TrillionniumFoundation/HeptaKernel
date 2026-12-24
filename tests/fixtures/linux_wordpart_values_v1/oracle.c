// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <limits.h>
typedef uint32_t u32; typedef uint16_t u16;
_Static_assert(sizeof(unsigned long)==8 && CHAR_BIT==8, "LP64 original profile only");
#include "macros.inc"
uint64_t wide_0(uint64_t v){return upper_32_bits((uint64_t)v);}
uint64_t wide_1(uint64_t v){return lower_32_bits((uint64_t)v);}
uint64_t wide_2(uint64_t v){return upper_16_bits((uint64_t)v);}
uint64_t wide_3(uint64_t v){return lower_16_bits((uint64_t)v);}
uint64_t wide_4(uint64_t v){return REPEAT_BYTE((uint64_t)v);}
uint64_t wide_5(uint64_t v){return REPEAT_BYTE_U32((uint64_t)v);}
uint64_t narrow_0(uint64_t v){return upper_32_bits((uint32_t)v);}
uint64_t narrow_1(uint64_t v){return lower_32_bits((uint32_t)v);}
uint64_t narrow_2(uint64_t v){return upper_16_bits((uint32_t)v);}
uint64_t narrow_3(uint64_t v){return lower_16_bits((uint32_t)v);}
uint64_t narrow_4(uint64_t v){return REPEAT_BYTE((uint32_t)v);}
uint64_t narrow_5(uint64_t v){return REPEAT_BYTE_U32((uint32_t)v);}
