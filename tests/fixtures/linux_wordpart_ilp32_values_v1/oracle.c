/* SPDX-License-Identifier: GPL-2.0-only */
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4 && sizeof(u64)==8,"true ILP32");
#include "../linux_wordpart_values_v1/macros.inc"
struct row {u32 mode,profile;u64 value,want;};
static const volatile struct row rows[]={
#include "rows.inc"
};
#define CASES(x) switch(mode){case 0:return upper_32_bits(x);case 1:return lower_32_bits(x);case 2:return upper_16_bits(x);case 3:return lower_16_bits(x);case 4:return REPEAT_BYTE(x);case 5:return REPEAT_BYTE_U32(x);}
static __attribute__((noinline)) u64 evaluate(u32 mode,u32 profile,u64 v){
    if(profile==0){unsigned long x=(unsigned long)v;CASES(x)}
    else {u64 x=v;CASES(x)}
    return ~0ULL;
}
void _start(void){
    u32 status=0;
    for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
        u64 expected=rows[i].want;
#ifdef WRONG_EXPECT
        if(i==0)expected^=1;
#endif
        if(evaluate(rows[i].mode,rows[i].profile,rows[i].value)!=expected){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
