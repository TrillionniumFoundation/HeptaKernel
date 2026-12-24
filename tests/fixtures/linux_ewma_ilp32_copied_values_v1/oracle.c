// SPDX-License-Identifier: GPL-2.0-only
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true ILP32");
#define BITS_PER_LONG 32
#define __always_inline inline __attribute__((always_inline))
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
typedef unsigned long long __u64;
typedef unsigned int u32;
typedef unsigned int __u32;
typedef unsigned long long u64;
#include "../linux_ewma_copied_values_v1/generic_fls.inc"
#define fls(x) generic_fls(x)
#include "../linux_ewma_copied_values_v1/generic___fls.inc"
#define __fls(x) generic___fls(x)
#include "../linux_ewma_copied_values_v1/fls64.inc"
#include "../linux_ewma_copied_values_v1/ilog2_u32.inc"
#include "../linux_ewma_copied_values_v1/ilog2_u64.inc"
#include "../linux_ewma_copied_values_v1/ilog2_macro.inc"
// Only private local fixtures. No real state, memory ordering or lock claims.
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x,v) ((x)=(v))
#define BUILD_BUG_ON(c) _Static_assert(!(c),"original BUILD_BUG_ON predicate")
#define BUILD_BUG_ON_NOT_POWER_OF_2(x) _Static_assert((x)!=0 && (((x)&((x)-1))==0),"original POWER OF TWO predicate")
#include "../linux_ewma_copied_values_v1/average.inc"

#if defined(BAD_PRECISION)
DECLARE_EWMA(invalid,31,2UL)
#elif defined(BAD_WEIGHT)
DECLARE_EWMA(invalid,8,3UL)
#else
typedef unsigned long (*profile_fn)(unsigned long,unsigned long,unsigned);
#include "profiles.inc"
struct row {unsigned mode,p,w;u64 i,v,want;};
static const volatile struct row rows[]={
#include "rows.inc"
};
void _start(void){
    unsigned status=0;
    for(unsigned k=0;k<sizeof(rows)/sizeof(rows[0]);k++){
        unsigned mode=rows[k].mode,p=rows[k].p,w=rows[k].w;
        u64 want=rows[k].want;
#ifdef WRONG_EXPECT
        if(k==0)want^=1;
#endif
        if(profiles[p*32+w]((unsigned long)rows[k].i,(unsigned long)rows[k].v,mode)!=want){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
#endif
