// SPDX-License-Identifier: GPL-2.0-only
// Original predicates and decay arithmetic on private copies, no real flags/drain.
#include <stdint.h>
#include <stdbool.h>
typedef uint8_t u8;
_Static_assert(sizeof(unsigned int)==4 && sizeof(int)==4 && sizeof(u8)==1,"original words");
#define CONFIG_PAGE_SHIFT 12
#define READ_ONCE(x) (x)
#define BIT(n) (1UL<<(n))
#include "page_shift.inc"
#include "flag_bit.inc"
#include "max3.inc"
#define __UNIQUE_ID(x) x
#define __careful_op3(op,x,y,z,ux,uy,uz) ({int ax=(x),ay=(y),az=(z);int amax=ax>ay?ax:ay;amax>az?amax:az;})
struct per_cpu_pages {
#include "fields.inc"
#include "pcp_flags.inc"
};
struct cpu_cacheinfo {
#include "cache_slice.inc"
};
uint64_t original_cache(uint64_t slice,uint64_t batch){
    struct cpu_cacheinfo info={.per_cpu_data_slice_size=(unsigned int)slice};
    struct per_cpu_pages local={.batch=(int)batch,.flags=255};
    struct per_cpu_pages *pcp=&local;struct cpu_cacheinfo *cci=&info;
#include "cache_prefix.inc"
    return (pcp->flags&PCPF_FREE_HIGH_BATCH)?1:0;
}
uint64_t original_decay(uint64_t mode,uint64_t high,uint64_t min,uint64_t count,uint64_t input_batch,uint64_t scale){
    (void)scale;
    struct per_cpu_pages local={.high=(int)high,.high_min=(int)min,.count=(int)count,.batch=(int)input_batch};
    struct per_cpu_pages *pcp=&local;
#include "decay_prefix.inc"
    (void)to_drain_batched;
    return mode==0?(uint64_t)pcp->high:mode==1?(uint64_t)(uint32_t)to_drain:mode==2?(uint64_t)todo:1;
}
uint64_t original_scale(void){return CONFIG_PCP_BATCH_SCALE_MAX;}
