// SPDX-License-Identifier: GPL-2.0-only
// Original aggregate executes only on private fixture arrays and private totals.
#include <stdint.h>
#include <stddef.h>
#include <string.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(long)==8 && sizeof(int)==4,"x86-64 original integer widths");
#define CONCAT_INNER(a,b) a##b
#define CONCAT(a,b) CONCAT_INNER(a,b)
#define __UNIQUE_ID(prefix) CONCAT(prefix,__COUNTER__)
#include "cmp.inc"
#include "min_t.inc"
#include "zone_types.inc"
#include "wm_enum.inc"
#define MAX_NR_ZONES __MAX_NR_ZONES
struct zone {
    unsigned long _watermark[NR_WMARK],watermark_boost;
    long managed_pages;
#include "reserve_type.inc"
};
struct pglist_data {
    struct zone node_zones[MAX_NR_ZONES];
#include "node_total_type.inc"
};
static struct pglist_data nodes[16];
static size_t count;
static unsigned long totalreserve_pages;
static struct pglist_data *first_online_pgdat(void){return count?nodes:NULL;}
static struct pglist_data *next_online_pgdat(struct pglist_data *p){size_t i=(size_t)(p-nodes)+1;return i<count?nodes+i:NULL;}
#define trace_mm_calculate_totalreserve_pages(x) ((void)(x))
static long atomic_long_read(const long *p){return *p;}
#include "foreach.inc"
#include "managed.inc"
#include "wmark.inc"
#include "high.inc"
#include "aggregate.inc"
static uint64_t read64(const unsigned char *b){uint64_t x;memcpy(&x,b,8);return x;}
uint64_t original_proposal(const unsigned char *p,size_t bytes){
    (void)bytes;
    unsigned mode=(unsigned)read64(p),selector=mode%3;
    size_t slots=read64(p+16),target=read64(p+24),zone=read64(p+32);
    const size_t stride=8+64*MAX_NR_ZONES;
    memset(nodes,0,sizeof(nodes));count=0;totalreserve_pages=0;
    for(size_t i=0;i<slots;i++){
        const unsigned char *row=p+40+i*stride;
        if(!read64(row))break;
        for(size_t j=0;j<MAX_NR_ZONES;j++){
            const unsigned char *z=row+8+j*64;
            struct zone *v=&nodes[i].node_zones[j];
            /* Selecting one zone by zeroing other private managed values
             * makes the original unsigned node total equal its contribution. */
            v->managed_pages=(long)(selector==2 && (i!=target || j!=zone)?0:read64(z));
            v->_watermark[WMARK_HIGH]=read64(z+8);v->watermark_boost=read64(z+16);
            for(size_t k=0;k<MAX_NR_ZONES;k++)v->lowmem_reserve[k]=(long)read64(z+24+k*8);
        }
        count++;
    }
    calculate_totalreserve_pages();
    return mode>=3?1:selector==0?totalreserve_pages:nodes[target].totalreserve_pages;
}
uint64_t original_zone_types(void){return __MAX_NR_ZONES;}
