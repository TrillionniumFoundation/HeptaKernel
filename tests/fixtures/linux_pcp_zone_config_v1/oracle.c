// SPDX-License-Identifier: GPL-2.0-only
// Original C expressions on a private value snapshot, no live PCP or topology.
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(int)==4,"x86-64 original integer widths");
#define min(x,y) ({ __auto_type a=(x); __auto_type b=(y); a<b?a:b; })
#define max(x,y) ({ __auto_type a=(x); __auto_type b=(y); a>b?a:b; })
#define CONFIG_PAGE_SHIFT 12
#define _AC(X,Y) X##Y
#include "page_size.inc"
#include "size.inc"
#include "minfrac.inc"
#include "wm_enum.inc"
struct zone {unsigned long _watermark[NR_WMARK],watermark_boost;long managed_pages;int nid;};
static int local_count,online_count;
static int zone_to_nid(const struct zone *z){return z->nid;}
static const int *cpumask_of_node(int node){(void)node;return &local_count;}
static int cpumask_weight(const int *n){return *n;}
static int num_online_cpus(void){return online_count;}
static long atomic_long_read(const long *p){return *p;}
static int fls_long(unsigned long n){return n?64-__builtin_clzl(n):0;}
#define ilog2(n) (fls_long(n)-1)
#include "rounddown.inc"
#include "roundmacro.inc"
#include "accessor.inc"
#include "wmark.inc"
#include "low.inc"
#include "batch.inc"
#include "high.inc"
static int percpu_pagelist_high_fraction;
uint64_t original_route(uint64_t mode,uint64_t managed,uint64_t low,uint64_t boost,uint64_t local,uint64_t adding,uint64_t online,uint64_t fraction){
    struct zone z={._watermark={[WMARK_LOW]=low},.watermark_boost=boost,.managed_pages=(long)managed};
    struct zone *zone=&z;
    int cpu_online=(int)adding;
    local_count=(int)local; online_count=(int)online;percpu_pagelist_high_fraction=(int)fraction;
    if(mode==0)return (uint64_t)zone_batchsize(zone);
    int new_high_min,new_high_max,new_batch;
#include "caller.inc"
    return (uint64_t)(mode==0?new_batch:mode==1?new_high_min:new_high_max);
}
uint64_t original_batch_scalar(uint64_t managed){
    struct zone z={.managed_pages=(long)managed};return zone_batchsize(&z);
}
uint64_t original_high_scalar(uint64_t batch,uint64_t total,uint64_t local,uint64_t adding,uint64_t online){
    struct zone z={._watermark={[WMARK_LOW]=total}};
    local_count=(int)local; online_count=(int)online;
    return zone_highsize(&z,(int)batch,(int)adding,0);
}
uint64_t original_total_scalar(uint64_t managed,uint64_t low,uint64_t boost,uint64_t fraction){
#ifdef CONFIG_MMU
    struct zone z={._watermark={[WMARK_LOW]=low},.watermark_boost=boost,.managed_pages=(long)managed};
    struct zone *zone=&z;int high_fraction=(int)fraction;unsigned long total_pages;
#include "total.inc"
    return total_pages;
#else
    return 0; /* No total calculation exists under NOMMU. */
#endif
}
