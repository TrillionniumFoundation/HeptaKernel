// SPDX-License-Identifier: GPL-2.0-only
// Local metadata oracle only; no page movement, claims, or live free lists.
#include <stdint.h>
#include <stdbool.h>
#include "migratetype.inc"
#include "fallback_enum.inc"
#include "fallback_table.inc"
static unsigned int pageblock_order;
static bool page_group_by_mobility_disabled;
struct list_head {bool nonempty;};
struct free_area {struct list_head free_list[MIGRATE_TYPES];unsigned long nr_free;};
static bool list_empty(const struct list_head *x){return !x->nonempty;}
#include "free_area_empty.inc"
#include "fallback_functions.inc"
uint64_t original_should_try_claim(uint64_t order,uint64_t block,uint64_t mt,uint64_t disabled){
    pageblock_order=block;page_group_by_mobility_disabled=disabled;
    return should_try_claim_block(order,mt);
}
uint64_t original_find_fallback(uint64_t order,uint64_t block,uint64_t mt,uint64_t control,uint64_t nr_free,uint64_t mask){
    pageblock_order=block;page_group_by_mobility_disabled=!!(control&2);
    struct free_area area={0};area.nr_free=nr_free;
    for(unsigned i=0;i<MIGRATE_TYPES;i++)area.free_list[i].nonempty=(mask>>i)&1;
    int out=255;enum fallback_result r=find_suitable_fallback(&area,order,mt,!!(control&1),(control&4)?&out:0);
    if(r!=FALLBACK_FOUND&&out!=255)return UINT64_MAX;
    return r|((uint64_t)out<<8);
}
