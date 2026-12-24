/* SPDX-License-Identifier: GPL-2.0-only */
#define BITS_PER_LONG 32
#define __always_inline inline __attribute__((always_inline))
#define __attribute_const__ __attribute__((const))
typedef unsigned int u32;
typedef unsigned long long u64;
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true ILP32");
#include "../linux_scalar_parity_fns_values_v1/generic_ffs.inc"
#include "../linux_scalar_parity_fns_values_v1/ffs_alias.inc"
#include "../linux_scalar_parity_fns_values_v1/fns.inc"
struct row {u64 value,n,want;};
static const volatile struct row rows[]={
#include "rows.inc"
};
static __attribute__((noinline)) u64 original(u64 w,u64 n){return fns((unsigned long)w,(u32)n);}
void _start(void){
    u32 status=0;
    for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
        u64 want=rows[i].want;
#ifdef WRONG_EXPECT
        if(i==0)want^=1;
#endif
        if(original(rows[i].value,rows[i].n)!=want){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
