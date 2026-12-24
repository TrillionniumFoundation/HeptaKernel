// SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note
#include <stdint.h>
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#include "constant.inc"
#include "fallback.inc"
#include "public.inc"
#include "halfword.inc"
uint64_t constant_0(uint64_t v){return ___constant_swab16(v);}
uint64_t constant_1(uint64_t v){return ___constant_swab32(v);}
uint64_t constant_2(uint64_t v){return ___constant_swab64(v);}
uint64_t constant_3(uint64_t v){return ___constant_swahw32(v);}
uint64_t constant_4(uint64_t v){return ___constant_swahb32(v);}
uint64_t fallback_0(uint64_t v){return __fswab16(v);}
uint64_t fallback_1(uint64_t v){return __fswab32(v);}
uint64_t fallback_2(uint64_t v){return __fswab64(v);}
uint64_t fallback_3(uint64_t v){return __fswahw32(v);}
uint64_t fallback_4(uint64_t v){return __fswahb32(v);}
uint64_t public_0(uint64_t v){return __swab16(v);}
uint64_t public_1(uint64_t v){return __swab32(v);}
uint64_t public_2(uint64_t v){return __swab64(v);}
uint64_t public_3(uint64_t v){return __swahw32(v);}
uint64_t public_4(uint64_t v){return __swahb32(v);}
