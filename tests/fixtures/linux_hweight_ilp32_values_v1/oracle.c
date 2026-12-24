// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned long long __u64;
typedef unsigned int u32;
#define BITS_PER_LONG 32
#define __always_inline inline __attribute__((always_inline))
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4 && sizeof(__u64)==8,"true ILP32");
#define EXPORT_SYMBOL(x)
#include "../linux_hweight_values_v1/software.inc"
#include "../linux_hweight_values_v1/arch.inc"
#include "../linux_hweight_values_v1/constant.inc"

#include "hweight_long.inc"
struct row {u32 mode;__u64 value,want;};
static const volatile struct row rows[]={
#include "rows.inc"
};
#define DO_CASES(a,b,c,d) switch(mode){case 0:return a(v);case 1:return b(v);case 2:return c(v);case 3:return d(v);}
static __attribute__((noinline)) __u64 constant(u32 mode,__u64 v){DO_CASES(__const_hweight8,__const_hweight16,__const_hweight32,__const_hweight64) return 0;}
static __attribute__((noinline)) __u64 software(u32 mode,__u64 v){DO_CASES(__sw_hweight8,__sw_hweight16,__sw_hweight32,__sw_hweight64) return 0;}
static __attribute__((noinline)) __u64 public(u32 mode,__u64 v){DO_CASES(hweight8,hweight16,hweight32,hweight64) return 0;}
void _start(void){
    u32 status=0;
    for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
        u32 m=rows[i].mode;__u64 v=rows[i].value,want=rows[i].want;
#ifdef WRONG_EXPECT
        if(i==0)want^=1;
#endif
        if(constant(m,v)!=want || software(m,v)!=want || public(m,v)!=want || (m==2 && hweight_long((unsigned long)v)!=want)){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
