// SPDX-License-Identifier: GPL-2.0-only
// Actual original PCP threshold feedback only on private snapshot fields.
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
_Static_assert(sizeof(int)==4 && sizeof(short)==2,"original integer widths");
#define CONCAT_INNER(a,b) a##b
#define CONCAT(a,b) CONCAT_INNER(a,b)
#define __UNIQUE_ID(prefix) CONCAT(prefix,__COUNTER__)
#define READ_ONCE(x) (x)
#define unlikely(x) (x)
#include "cmp.inc"
#include "max_t.inc"
#include "clamp.inc"
#define min(x,y) __cmp_once(min,int,x,y)
#define max(x,y) __cmp_once(max,int,x,y)
#define clamp(x,lo,hi) ({int vx=(x),vl=(lo),vh=(hi);__clamp(vx,vl,vh);})
#include "zone_flags.inc"
struct zone {unsigned long flags;};
struct per_cpu_pages {
#include "fields.inc"
#include "free_count.inc"
};
static bool test_bit(unsigned bit,const unsigned long *flags){return (*flags>>bit)&1UL;}
#include "function.inc"
static uint64_t read64(const unsigned char *p){uint64_t x;memcpy(&x,p,8);return x;}
uint64_t original_high(const unsigned char *p,size_t bytes){
    (void)bytes;uint64_t mode=read64(p);
    struct per_cpu_pages local={.high=(int)read64(p+8),.high_min=(int)read64(p+16),.high_max=(int)read64(p+24),.batch=(int)read64(p+32),.free_count=(short)read64(p+40),.count=(int)read64(p+48)};
    struct zone z={.flags=(read64(p+64)<<ZONE_RECLAIM_ACTIVE)|(read64(p+72)<<ZONE_BELOW_HIGH)};
    int result=nr_pcp_high(&local,&z,local.batch,read64(p+56));
    return mode==2?1:mode==1?(uint64_t)local.high:(uint64_t)result;
}
uint64_t original_scale(void){return CONFIG_PCP_BATCH_SCALE_MAX;}
