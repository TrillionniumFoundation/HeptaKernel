// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stddef.h>
#include <limits.h>
_Static_assert(sizeof(unsigned long)==8,"LP64");
#define BITS_PER_LONG 64
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
typedef uint64_t __u64;
typedef uint32_t u32;
typedef uint64_t u64;
#include "generic_fls.inc"
#define fls(x) generic_fls(x)
#include "generic___fls.inc"
#define __fls(x) generic___fls(x)
#include "fls64.inc"
#include "ilog2_u32.inc"
#include "ilog2_u64.inc"
#include "ilog2_macro.inc"
// Only private local fixtures. No real state, memory ordering or lock claims.
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define BUILD_BUG_ON(c) _Static_assert(!(c),"original BUILD_BUG_ON predicate")
#define BUILD_BUG_ON_NOT_POWER_OF_2(x) _Static_assert((x)!=0 && (((x)&((x)-1))==0),"original POWER OF TWO predicate")
#include "average.inc"
#if defined(BAD_PRECISION)
DECLARE_EWMA(invalid,31,2UL)
#elif defined(BAD_WEIGHT)
DECLARE_EWMA(invalid,8,3UL)
#else
typedef uint64_t (*profile_fn)(uint64_t,uint64_t,unsigned);
#include "profiles.inc"
uint64_t original_value(uint64_t internal,uint64_t val,unsigned p,unsigned w,unsigned mode) {
    if(p>30 || w>63 || mode>1)return UINT64_MAX;
    return profiles[p*64+w](internal,val,mode);
}
#endif
