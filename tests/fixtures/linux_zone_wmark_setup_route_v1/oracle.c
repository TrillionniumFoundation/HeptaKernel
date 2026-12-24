// SPDX-License-Identifier: GPL-2.0-only
// Exact original zone iterator and arithmetic on private copied values only.
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(int)==4,"x86-64 widths");
typedef unsigned long long u64;
#define CONFIG_PAGE_SHIFT 12
#define CONCAT_INNER(a,b) a##b
#define CONCAT(a,b) CONCAT_INNER(a,b)
#define __UNIQUE_ID(prefix) CONCAT(prefix,__COUNTER__)
#include "../linux_zone_wmark_setup_proposal_v1/page_shift.inc"
#include "../linux_zone_wmark_setup_proposal_v1/swap.inc"
#include "../linux_zone_wmark_setup_proposal_v1/wm_enum.inc"
#include "../linux_zone_wmark_setup_proposal_v1/mult_frac.inc"
#include "../linux_zone_wmark_setup_proposal_v1/cmp.inc"
#include "../linux_zone_wmark_setup_proposal_v1/max_t.inc"
#include "../linux_zone_wmark_setup_proposal_v1/clamp.inc"
#define clamp(val,lo,hi) ({unsigned long v=(val), l=(lo), h=(hi);__clamp(v,l,h);})
#include "../linux_zone_wmark_setup_proposal_v1/div64.inc"
#include "../linux_zone_wmark_setup_proposal_v1/div64ul.inc"
#include "zone_types.inc"
#define MAX_NR_ZONES __MAX_NR_ZONES
#define MAX_NUMNODES 16
typedef struct pglist_data pg_data_t;
struct zone {unsigned long _watermark[NR_WMARK],watermark_boost;long managed_pages;pg_data_t *zone_pgdat;};
struct pglist_data {int node_id;struct zone node_zones[MAX_NR_ZONES];};
static pg_data_t nodes[MAX_NUMNODES];
static int count;
#define NODE_DATA(n) (&nodes[(n)])
#define first_online_node 0
static int next_online_node(int i){return i+1<count?i+1:MAX_NUMNODES;}
#ifdef CONFIG_HIGHMEM
static int movable_zone=ZONE_HIGHMEM;
#else
static int movable_zone __attribute__((unused))=ZONE_NORMAL;
#endif
#include "first_pgdat.inc"
#include "next_pgdat.inc"
#include "next_zone.inc"
#include "for_each_zone.inc"
#include "zone_idx.inc"
#include "is_highmem_idx.inc"
#include "is_highmem.inc"
static long atomic_long_read(const long *p){return *p;}
#include "../linux_zone_wmark_setup_proposal_v1/managed.inc"
#include "../linux_zone_wmark_setup_proposal_v1/wmark.inc"
#include "../linux_zone_wmark_setup_proposal_v1/min.inc"
#include "../linux_zone_wmark_setup_proposal_v1/low.inc"
#include "../linux_zone_wmark_setup_proposal_v1/high.inc"
static uint64_t load(const unsigned char *p){uint64_t x;memcpy(&x,p,8);return x;}
uint64_t original_route(const unsigned char *p,size_t n){
    (void)n;uint64_t mode=load(p),target=load(p+24),zi=load(p+32);
    int min_free_kbytes=(int)load(p+40),watermark_scale_factor=(int)load(p+48);
    count=(int)load(p+16);memset(nodes,0,sizeof(nodes));
    for(int i=0;i<count;i++){
        nodes[i].node_id=i;
        for(size_t j=0;j<MAX_NR_ZONES;j++){
            struct zone *z=&nodes[i].node_zones[j];
            z->managed_pages=(long)load(p+56+8*((size_t)i*MAX_NR_ZONES+j));
            z->zone_pgdat=&nodes[i];z->watermark_boost=UINT64_MAX;
        }
    }
#include "../linux_zone_wmark_setup_proposal_v1/pages_min.inc"
    unsigned long lowmem_pages=0;struct zone *zone;
#include "aggregate.inc"
    if(!lowmem_pages)return UINT64_MAX; /* Defined adapter guard, original divide would be undefined. */
    for_each_zone(zone){
        u64 tmp;
#include "../linux_zone_wmark_setup_proposal_v1/arithmetic.inc"
    }
    zone=&nodes[target].node_zones[zi];
    return mode==5?1:mode==4?zone->watermark_boost:zone->_watermark[mode];
}
uint64_t original_zone_types(void){return MAX_NR_ZONES;}
