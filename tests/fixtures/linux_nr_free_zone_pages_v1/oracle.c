// SPDX-License-Identifier: GPL-2.0-only
// Exact original local zonelist iterator and aggregate. No live kernel access.
#include <stdint.h>
#include <string.h>
#include <stddef.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(int)==4,"x86-64 words");
#define likely(x) (x)
#define unlikely(x) (x)
#ifndef __always_inline
#define __always_inline inline
#endif
typedef unsigned long nodemask_t;
#include "zone_types.inc"
#include "wm_enum.inc"
struct zone {unsigned long _watermark[NR_WMARK],watermark_boost;long managed_pages; };
#define MAX_NUMNODES 64
#define MAX_NR_ZONES __MAX_NR_ZONES
#include "maxzones.inc"
#include "zoneref.inc"
#include "zonelist.inc"
static struct zonelist local_list;
#define GFP_KERNEL 0
static int numa_node_id(void){return 0;}
static struct zonelist *node_zonelist(int n,int gfp){(void)n;(void)gfp;return &local_list;}
static long atomic_long_read(const long *p){return *p;}
#include "zone.inc"
#include "index.inc"
#include "mask.inc"
#include "next_slow.inc"
#include "next.inc"
#include "first.inc"
#include "foreach_mask.inc"
#include "foreach.inc"
#include "managed.inc"
#include "wmark.inc"
#include "high.inc"
#include "aggregate.inc"
static uint64_t read64(const unsigned char *p){uint64_t x;memcpy(&x,p,8);return x;}
uint64_t original_aggregate(const unsigned char *p,size_t n){
    (void)n;
    const uint64_t mode=read64(p),offset=read64(p+16),count=read64(p+24);
    struct zone zones[129];
    struct zoneref *zonerefs=local_list._zonerefs;
    for(uint64_t i=0;i<count;i++,zonerefs++){
        const unsigned char *r=p+32+40*i;
        if(!read64(r)){
#include "sentinel.inc"
            break;
        }
        zones[i]=(struct zone){._watermark={[WMARK_HIGH]=read64(r+24)},.watermark_boost=read64(r+32),.managed_pages=(long)read64(r+16)};
        zonerefs->zone=&zones[i];zonerefs->zone_idx=(int)read64(r+8);
    }
    uint64_t sum=nr_free_zone_pages((int)offset);
    return mode?1:sum;
}
uint64_t original_zone_types(void){return __MAX_NR_ZONES;}
