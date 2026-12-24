// SPDX-License-Identifier: GPL-2.0-only
// Host snapshot adapter for exact original pinned Linux function bodies.
// Model list emptiness and zone counters, never a physical page or live zone.
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "mmzone_constants.inc"
#include "page_alloc_flags.inc"
#define likely(x) (x)
#define unlikely(x) (x)
#define READ_ONCE(x) (x)
#define min(a,b) ((a)<(b)?(a):(b))
typedef unsigned int gfp_t;
enum {NR_FREE_PAGES,NR_FREE_CMA_PAGES};
struct list_head {bool nonempty;};
struct free_area {struct list_head free_list[MIGRATE_TYPES];unsigned long nr_free;};
struct zone {
    unsigned long nr_free_highatomic;
    unsigned long supplied_free;
    unsigned long supplied_cma;
    long lowmem_reserve[1];
    struct free_area free_area[NR_PAGE_ORDERS];
    unsigned long watermark_boost;
    unsigned long _watermark[NR_WMARK];
};
static bool list_empty(const struct list_head *x){return !x->nonempty;}
static unsigned long zone_page_state(struct zone *z,int item){return item==NR_FREE_CMA_PAGES?z->supplied_cma:z->supplied_free;}
#include "free_area_empty.inc"
#include "page_alloc_functions.inc"
uint64_t linux_zone_watermark_oracle(const void *raw){
    uint64_t w[34];memcpy(w,raw,sizeof(w));struct zone z={0};
    z.supplied_free=w[4];z.nr_free_highatomic=w[7];z.supplied_cma=w[8];z.lowmem_reserve[0]=(long)w[6];
    z._watermark[WMARK_MIN]=w[9];z.watermark_boost=w[10];
    for(unsigned i=0;i<NR_PAGE_ORDERS;i++){
        unsigned long mask=w[13+2*i];z.free_area[i].nr_free=w[12+2*i];
        for(unsigned j=0;j<MIGRATE_PCPTYPES;j++)z.free_area[i].free_list[j].nonempty=(mask>>j)&1;
        z.free_area[i].free_list[MIGRATE_HIGHATOMIC].nonempty=(mask>>3)&1;
#ifdef CONFIG_CMA
        z.free_area[i].free_list[MIGRATE_CMA].nonempty=(mask>>4)&1;
#endif
#ifdef CONFIG_MEMORY_ISOLATION
        z.free_area[i].free_list[MIGRATE_ISOLATE].nonempty=(mask>>5)&1;
#endif
    }
    if(w[0]==0)return (uint64_t)__zone_watermark_unusable_free(&z,(unsigned int)w[2],(unsigned int)w[3]);
    if(w[0]==1)return __zone_watermark_ok(&z,(unsigned int)w[2],w[5],0,(unsigned int)w[3],(long)w[4]);
    return zone_watermark_fast(&z,(unsigned int)w[2],w[5],0,(unsigned int)w[3],0);
}
