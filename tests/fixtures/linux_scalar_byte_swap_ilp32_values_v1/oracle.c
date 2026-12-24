// SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4 && sizeof(__u64)==8,"true ILP32");
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#include "../linux_scalar_byte_swap_values_v1/constant.inc"
#include "../linux_scalar_byte_swap_values_v1/fallback.inc"
#include "../linux_scalar_byte_swap_values_v1/public.inc"
#include "../linux_scalar_byte_swap_values_v1/halfword.inc"

struct row {__u32 mode;__u64 value,want;};
static const volatile struct row rows[]={
#include "rows.inc"
};
#define DO_CASES(a,b,c,d,e) switch(mode){case 0:return a(v);case 1:return b(v);case 2:return c(v);case 3:return d(v);case 4:return e(v);}
static __attribute__((noinline)) __u64 constant(__u32 mode,__u64 v){DO_CASES(___constant_swab16,___constant_swab32,___constant_swab64,___constant_swahw32,___constant_swahb32) return 0;}
static __attribute__((noinline)) __u64 fallback(__u32 mode,__u64 v){DO_CASES(__fswab16,__fswab32,__fswab64,__fswahw32,__fswahb32) return 0;}
static __attribute__((noinline)) __u64 public(__u32 mode,__u64 v){DO_CASES(__swab16,__swab32,__swab64,__swahw32,__swahb32) return 0;}
void _start(void){
    __u32 status=0;
    for(__u32 i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
        __u32 m=rows[i].mode;__u64 v=rows[i].value,want=rows[i].want;
#ifdef WRONG_EXPECT
        if(i==0)want^=1;
#endif
        if(constant(m,v)!=want || fallback(m,v)!=want || public(m,v)!=want){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
