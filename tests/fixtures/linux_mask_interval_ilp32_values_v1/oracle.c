// SPDX-License-Identifier: GPL-2.0-only
#include <stdbool.h>
typedef unsigned char u8; typedef unsigned short u16; typedef unsigned int u32; typedef unsigned long long u64;
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4 && sizeof(u64)==8,"true ILP32");
#include "../linux_mask_interval_values_v1/force.inc"
#include "../linux_mask_interval_values_v1/compile_assert.inc"
#include "../linux_mask_interval_values_v1/build_bug.inc"
#include "../linux_mask_interval_values_v1/constexpr.inc"
#include "../linux_mask_interval_values_v1/signed.inc"
#include "../linux_mask_interval_values_v1/const_true.inc"
#include "../linux_mask_interval_values_v1/type_max.inc"
#include "../linux_mask_interval_values_v1/uapi_const.inc"
#include "../linux_mask_interval_values_v1/uapi_ull.inc"
#include "../linux_mask_interval_values_v1/vdso_ull.inc"
#include "../linux_mask_interval_values_v1/bit_ull.inc"
#include "../linux_mask_interval_values_v1/bits_width.inc"
#include "../linux_mask_interval_values_v1/genmask.inc"

#ifndef CONTROL
struct row {u32 width,h,l;u64 want;};
static const volatile struct row rows[]={
#include "rows.inc"
};
static __attribute__((noinline)) u64 fixed(u32 w,int h,int l){
    switch(w){case 8:return GENMASK_U8(h,l);case 16:return GENMASK_U16(h,l);case 32:return GENMASK_U32(h,l);case 64:return GENMASK_U64(h,l);}
    return 0;
}
static __attribute__((noinline)) u64 single(u32 w,int bit){
    switch(w){case 8:return BIT_U8(bit);case 16:return BIT_U16(bit);case 32:return BIT_U32(bit);case 64:return BIT_U64(bit);}
    return 0;
}
static __attribute__((noinline)) u64 along(int h,int l){return GENMASK(h,l);}
static __attribute__((noinline)) u64 ullong(int h,int l){return GENMASK_ULL(h,l);}
void _start(void){
    u32 status=0;
    for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
        u32 w=rows[i].width,h=rows[i].h,l=rows[i].l;u64 want=rows[i].want;
#ifdef WRONG_EXPECT
        if(i==0)want^=1;
#endif
        if(fixed(w,(int)h,(int)l)!=want || (h==l && single(w,(int)h)!=want) ||
           (w==32 && along((int)h,(int)l)!=want)||(w==64 && ullong((int)h,(int)l)!=want)){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
#else
u64 test(void){return CONTROL;}
#endif
