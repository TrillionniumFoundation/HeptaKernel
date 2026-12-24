/* SPDX-License-Identifier: GPL-2.0-only */
#define __always_inline inline __attribute__((always_inline))
#define __attribute_const__ __attribute__((const))
#ifdef TARGET32
#define BITS_PER_LONG 32
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4,"true ILP32");
#else
#define BITS_PER_LONG 64
_Static_assert(sizeof(unsigned long)==8 && sizeof(void*)==8,"LP64");
#endif
#include <asm/types.h>
typedef __u32 u32;
typedef __u64 u64;
#include "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/__fls.h"
#include "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls.h"
#include "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls64.h"
#include "order.inc"
u64 original32(u64 v){return (u64)get_count_order((u32)v);}
u64 original_long(u64 v){return (u64)get_count_order_long((unsigned long)v);}
#ifdef TARGET32
struct row {u64 value,want;};
static const volatile struct row rows[]={
#include "rows.inc"
};
void _start(void){
    u32 status=0;
    for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
        u64 v=rows[i].value,want=rows[i].want;
#ifdef WRONG_EXPECT
        if(i==0)want^=1;
#endif
        if(original32(v)!=want || original_long(v)!=want){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
#endif
