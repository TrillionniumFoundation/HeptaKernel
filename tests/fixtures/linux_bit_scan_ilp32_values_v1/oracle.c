/* SPDX-License-Identifier: GPL-2.0-only */
#define __always_inline inline __attribute__((always_inline))
#define __attribute_const__ __attribute__((const))
#define BITS_PER_LONG 32
#include <asm/types.h>
typedef __u32 u32;
typedef __u64 u64;
_Static_assert(sizeof(unsigned long)==4 && sizeof(void*)==4 && sizeof(u64)==8,"true ILP32");
#include "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/__fls.h"
#include "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls.h"
#include "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls64.h"
#include "tests/linux_reference/gcd_locked/include/asm-generic/bitops/__ffs.h"
#include "tests/linux_reference/bit_scan_locked/include/asm-generic/bitops/ffs.h"
#include "ffs64.inc"
struct row {u32 mode;u64 value,want;};
static const volatile struct row rows[]={
#include "rows.inc"
};
static __attribute__((noinline)) u64 original(u32 mode,u64 v){
    switch(mode){
    case 0:return generic_fls((u32)v);
    case 1:return fls64(v);
    case 2:return generic_ffs((int)(u32)v);
    case 3:return (u64)(fls64(v)-1);
    case 4:return __ffs64(v);
    }
    return ~0ULL;
}
void _start(void){
    u32 status=0;
    for(u32 i=0;i<sizeof(rows)/sizeof(rows[0]);i++){
        u32 m=rows[i].mode;u64 v=rows[i].value,want=rows[i].want;
#ifdef WRONG_EXPECT
        if(i==0)want^=1;
#endif
        if(original(m,v)!=want || (m==0 && (u32)v && generic___fls((u32)v)+1!=want) ||
           (m==2 && (u32)v && generic___ffs((u32)v)+1!=want)){status=1;break;}
    }
    __asm__ volatile("int $0x80"::"a"(1),"b"(status));__builtin_unreachable();
}
