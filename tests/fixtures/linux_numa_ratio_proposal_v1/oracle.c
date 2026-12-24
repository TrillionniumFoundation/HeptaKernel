// SPDX-License-Identifier: GPL-2.0-only
// Original NUMA ratio calculations only in private local copied structures.
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(int)==4,"x86-64 original widths");
#include "../linux_zone_wmark_setup_route_v1/zone_types.inc"
#define MAX_NR_ZONES __MAX_NR_ZONES
#define MAX_NUMNODES 16
typedef struct pglist_data pg_data_t;
struct zone {long managed_pages;pg_data_t *zone_pgdat;};
struct pglist_data {int node_id;struct zone node_zones[MAX_NR_ZONES];
#include "pgdat_fields.inc"
};
static pg_data_t nodes[MAX_NUMNODES];
static int count;
static int sysctl_min_unmapped_ratio,sysctl_min_slab_ratio;
#define NODE_DATA(n) (&nodes[(n)])
#define first_online_node 0
static int next_online_node(int i){return i+1<count?i+1:MAX_NUMNODES;}
#include "../linux_zone_wmark_setup_route_v1/first_pgdat.inc"
#include "../linux_zone_wmark_setup_route_v1/next_pgdat.inc"
#include "../linux_zone_wmark_setup_route_v1/next_zone.inc"
#include "../linux_zone_wmark_setup_route_v1/for_each_zone.inc"
#include "for_each_pgdat.inc"
static long atomic_long_read(const long *p){return *p;}
#include "../linux_zone_wmark_setup_proposal_v1/managed.inc"
#include "unmapped.inc"
#include "slab.inc"
static uint64_t load(const unsigned char *p){uint64_t x;memcpy(&x,p,8);return x;}
static void reset(int n){
    count=n;memset(nodes,0,sizeof(nodes));
    for(int i=0;i<count;i++){
        nodes[i].node_id=i;nodes[i].min_unmapped_pages=nodes[i].min_slab_pages=UINT64_MAX;
        for(size_t j=0;j<MAX_NR_ZONES;j++)nodes[i].node_zones[j].zone_pgdat=&nodes[i];
    }
}
uint64_t original_route(const unsigned char *p,size_t bytes){
    (void)bytes;uint64_t mode=load(p),target=load(p+24);
    sysctl_min_unmapped_ratio=(int)load(p+32);sysctl_min_slab_ratio=(int)load(p+40);reset((int)load(p+16));
    for(int i=0;i<count;i++)
        for(size_t j=0;j<MAX_NR_ZONES;j++)nodes[i].node_zones[j].managed_pages=(long)load(p+48+8*((size_t)i*MAX_NR_ZONES+j));
    setup_min_unmapped_ratio();setup_min_slab_ratio();
    return mode==0?nodes[target].min_unmapped_pages:mode==1?nodes[target].min_slab_pages:1;
}
uint64_t original_contribution(uint64_t managed,uint64_t ratio){
    reset(1);nodes[0].node_zones[0].managed_pages=(long)managed;
    sysctl_min_unmapped_ratio=sysctl_min_slab_ratio=(int)ratio;
    setup_min_unmapped_ratio();setup_min_slab_ratio();
    return nodes[0].min_unmapped_pages==nodes[0].min_slab_pages?nodes[0].min_slab_pages:UINT64_MAX;
}
uint64_t original_zone_types(void){return MAX_NR_ZONES;}
