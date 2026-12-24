// SPDX-License-Identifier: GPL-2.0-only
// Local metadata selection only; original loops stop before any page effect.
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "../linux_migrate_fallback_v1/migratetype.inc"
#include "../linux_migrate_fallback_v1/fallback_enum.inc"
#include "../linux_migrate_fallback_v1/fallback_table.inc"
#include "nofragment.inc"
#define MAX_PAGE_ORDER 10
#define NR_PAGE_ORDERS (MAX_PAGE_ORDER+1)
static unsigned int pageblock_order;
static bool page_group_by_mobility_disabled;
struct list_head {bool nonempty;};
struct free_area {struct list_head free_list[MIGRATE_TYPES];unsigned long nr_free;uint64_t mask;};
struct zone {struct free_area free_area[NR_PAGE_ORDERS];};
struct page;
static bool list_empty(const struct list_head *x){return !x->nonempty;}
#include "../linux_migrate_fallback_v1/free_area_empty.inc"
#include "../linux_migrate_fallback_v1/fallback_functions.inc"
typedef uint64_t (*native_fn)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
static native_fn native;
static unsigned calls,last_order,last_result;
static bool invalid;
static enum fallback_result route_find(struct free_area *area,unsigned int order,int mt,bool claimable,int *mt_out){
    calls++;last_order=order;enum fallback_result ret;
    if(native){
        uint64_t control=(claimable?1:0)|(page_group_by_mobility_disabled?2:0)|(mt_out?4:0);
        uint64_t result=native(order,pageblock_order,mt,control,area->nr_free,area->mask);
        if(result==UINT64_MAX||(result&255)>2){invalid=true;ret=FALLBACK_EMPTY;}
        else {ret=result&255;if(ret==FALLBACK_FOUND&&mt_out)*mt_out=result>>8;}
    }else ret=find_suitable_fallback(area,order,mt,claimable,mt_out);
    last_result=ret;return ret;
}
#define find_suitable_fallback route_find
static uint64_t found(unsigned order,unsigned mt){return invalid?UINT64_MAX:((uint64_t)calls<<24)|((uint64_t)mt<<16)|((uint64_t)order<<8);}
static uint64_t finish(void){
    if(invalid)return UINT64_MAX;
    return ((uint64_t)calls<<24)|((uint64_t)255<<16)|(last_result==FALLBACK_NOCLAIM?((uint64_t)last_order<<8)|2:((uint64_t)255<<8)|1);
}
static uint64_t claim_route(struct zone *zone,int order,int start_migratetype,unsigned int alloc_flags){
    struct free_area *area;int current_order;
#include "claim_prefix.inc"
        return found(current_order,fallback_mt); // stop before original get_page_from_free_area
    }
    return finish();
}
static uint64_t steal_route(struct zone *zone,int order,int start_migratetype){
    struct free_area *area;int current_order,fallback_mt;
#include "steal_prefix.inc"
        return found(current_order,fallback_mt); // stop before original get_page_from_free_area
    }
    return finish();
}
uint64_t linux_fallback_route_original(const void *raw,native_fn callback){
    uint64_t w[30];memcpy(w,raw,sizeof(w));struct zone z={0};
    pageblock_order=w[2];page_group_by_mobility_disabled=w[4]!=0;native=callback;calls=0;last_result=FALLBACK_EMPTY;last_order=0;invalid=false;
    for(unsigned i=0;i<NR_PAGE_ORDERS;i++){
        z.free_area[i].nr_free=w[8+2*i];z.free_area[i].mask=w[9+2*i];
        for(unsigned j=0;j<MIGRATE_TYPES;j++)z.free_area[i].free_list[j].nonempty=(z.free_area[i].mask>>j)&1;
    }
    if(w[0]==0)return claim_route(&z,w[1],w[3],w[5]);
    return steal_route(&z,w[1],w[3]);
}
