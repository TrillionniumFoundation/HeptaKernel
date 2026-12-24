// SPDX-License-Identifier: GPL-2.0-only
// Original caller slice, operating on local metadata only.
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "../linux_zone_watermark_v1/mmzone_constants.inc"
#include "../linux_zone_watermark_v1/page_alloc_flags.inc"
typedef unsigned int gfp_t;
typedef uint64_t (*original_fn)(const void*);
typedef uint64_t (*native_fn)(const void*,uint64_t);
struct zone {
    unsigned long flags,_watermark[NR_WMARK],watermark_boost;
    const uint64_t *snapshot;
    original_fn original;
    native_fn native;
    unsigned calls;
    bool invalid;
};
struct alloc_context {int highest_zoneidx;};
static bool test_bit(unsigned bit,const unsigned long *flags){return !!(*flags&(1UL<<bit));}
static void set_bit(unsigned bit,unsigned long *flags){*flags|=1UL<<bit;}
#include "zone_wmark_helpers.inc"
static bool zone_watermark_fast(struct zone *z,unsigned order,unsigned long mark,int highest_zoneidx,unsigned int flags,gfp_t gfp){
    (void)order;(void)highest_zoneidx;(void)flags;(void)gfp;
    uint64_t snapshot[34];memcpy(snapshot,z->snapshot,sizeof(snapshot));snapshot[5]=mark;z->calls++;
    uint64_t r=z->native?z->native(snapshot,sizeof(snapshot)):z->original(snapshot);
    if(r>1){z->invalid=true;return false;}
    return r==1;
}
static uint64_t finish(const struct zone *z,unsigned route){
    if(z->invalid)return UINT64_MAX;
    return route|((uint64_t)test_bit(ZONE_BELOW_HIGH,&z->flags)<<8)|((uint64_t)z->calls<<16);
}
uint64_t linux_zone_route_original(const uint64_t *control,const uint64_t *input,original_fn original,native_fn native){
    struct zone local={0};struct zone *zone=&local;struct alloc_context ctx={0};const struct alloc_context *ac=&ctx;
    zone->snapshot=input;zone->original=original;zone->native=native;
    if(control[0])set_bit(ZONE_BELOW_HIGH,&zone->flags);
    for(unsigned i=0;i<NR_WMARK;i++)zone->_watermark[i]=control[1+i];
    zone->watermark_boost=control[5];
    unsigned int order=input[2],alloc_flags=input[3];unsigned long mark;gfp_t gfp_mask=0;
#include "get_page_from_freelist_slice.inc"
        // The next upstream operation is an effectful cond_accept_memory.
        // Stop here; return only the metadata path label.
        return finish(zone,2);
    }
try_this_zone:
    // Stop before rmqueue; no actual frame, flags or reclaim is published.
    return finish(zone,1);
}
