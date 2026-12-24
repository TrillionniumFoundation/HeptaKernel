/* SPDX-License-Identifier: LGPL-2.0+ */
#include <stdint.h>
#include <stdbool.h>
#include <assert.h>
typedef int64_t time64_t;
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint64_t u64;
struct tm {int tm_sec,tm_min,tm_hour,tm_mday,tm_mon;long tm_year;int tm_wday,tm_yday;};
_Static_assert(sizeof(long)==8, "LP64 original");
static inline int64_t div_s64_rem(int64_t n,int d,int *r){*r=n%d;return n/d;}
static inline u64 div64_u64_rem(u64 n,u64 d,u64 *r){*r=n%d;return n/d;}
#define upper_32_bits(n) ((u32)((n)>>32))
#define lower_32_bits(n) ((u32)(n))
#define EXPORT_SYMBOL(x)
#include "original.inc"
u64 original_day(u64 raw,u64 mode){
    int64_t d=(int64_t)raw;
    assert(d>=-106751991167300LL&&d<=106751991167300LL&&mode>=1&&mode<=4);
    struct tm r={0};
    time64_to_tm(d*86400,0,&r);
    assert(r.tm_hour==0&&r.tm_min==0&&r.tm_sec==0);
    switch(mode){case 1:return r.tm_year;case 2:return r.tm_mon;case 3:return r.tm_mday;case 4:return r.tm_yday;}
    return 0;
}
