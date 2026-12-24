/* SPDX-License-Identifier: GPL-2.0-only */
typedef unsigned int u32;
typedef unsigned long long u64;
#ifdef TARGET32
#define BITS_PER_LONG 32
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true ILP32");
#else
#define BITS_PER_LONG 64
_Static_assert(sizeof(unsigned long)==8 && sizeof(void*)==8,"LP64");
#endif
#define EXPORT_SYMBOL(x)
#define BUILD_BUG_ON(c) _Static_assert(!(c),"original build predicate")
#include "unit_constants.inc"
#include "round.inc"
#include "round_alias.inc"
#include "profile.inc"
#include "inline.inc"
#include "external.inc"
u64 original_msec(u64 j){return jiffies_to_msecs((unsigned long)j);}
u64 original_usec(u64 j){return jiffies_to_usecs((unsigned long)j);}
#ifdef TARGET32
struct row {u64 j,msec,usec;};
static const volatile struct row rows[]={
#include "rows.inc"
};
void _start(void){
    u32 status=0;
    for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
        u64 m=rows[i].msec,u=rows[i].usec;
#ifdef WRONG_EXPECT
        if(i==0)m^=1;
#endif
        if(original_msec(rows[i].j)!=m || original_usec(rows[i].j)!=u){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
#endif
