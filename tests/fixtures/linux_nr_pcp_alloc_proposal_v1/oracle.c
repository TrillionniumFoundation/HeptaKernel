// SPDX-License-Identifier: GPL-2.0-only
// Exact original PCP allocation count/feedback on disposable private values.
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
typedef uint8_t u8;
_Static_assert(sizeof(int)==4 && sizeof(u8)==1,"original integer widths");
#define CONCAT_INNER(a,b) a##b
#define CONCAT(a,b) CONCAT_INNER(a,b)
#define __UNIQUE_ID(prefix) CONCAT(prefix,__COUNTER__)
#define READ_ONCE(x) (x)
#define unlikely(x) (x)
#include "../linux_nr_pcp_high_proposal_v1/cmp.inc"
#include "../linux_nr_pcp_high_proposal_v1/clamp.inc"
#define min(x,y) __cmp_once(min,int,x,y)
#define max(x,y) __cmp_once(max,int,x,y)
#define clamp(x,lo,hi) ({int vx=(x),vl=(lo),vh=(hi);__clamp(vx,vl,vh);})
#include "../linux_nr_pcp_high_proposal_v1/zone_flags.inc"
struct zone {unsigned long flags;};
struct per_cpu_pages {
#include "../linux_nr_pcp_high_proposal_v1/fields.inc"
#include "alloc_factor.inc"
};
static bool test_bit(unsigned bit,const unsigned long *flags){return (*flags>>bit)&1UL;}
#include "function.inc"
static uint64_t read64(const unsigned char *p){uint64_t x;memcpy(&x,p,8);return x;}
uint64_t original_alloc(const unsigned char *p,size_t bytes){
    (void)bytes;uint64_t mode=read64(p);
    struct per_cpu_pages local={.high=(int)read64(p+8),.high_min=(int)read64(p+16),.high_max=(int)read64(p+24),.batch=(int)read64(p+32),.count=(int)read64(p+40),.alloc_factor=(u8)read64(p+56)};
    struct zone z={.flags=read64(p+72)<<ZONE_BELOW_HIGH};
    int result=nr_pcp_alloc(&local,&z,(int)read64(p+48));
    return mode==3?1:mode==2?local.alloc_factor:mode==1?(uint64_t)local.high:(uint64_t)result;
}
uint64_t original_scale(void){return CONFIG_PCP_BATCH_SCALE_MAX;}
