// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <limits.h>
#include <assert.h>
_Static_assert(sizeof(long)==8 && LONG_MIN == (-LONG_MAX-1), "LP64 two's complement");
enum { NR_FREE_PAGES, NR_ACTIVE_FILE, NR_INACTIVE_FILE, NR_SLAB_RECLAIMABLE_B, NR_KERNEL_MISC_RECLAIMABLE };
struct zone { unsigned long low; };
static struct zone fixture[3];
static unsigned long values[5],totalreserve_pages;
#define for_each_zone(z) for ((z)=fixture;(z)!=fixture+3;++(z))
#define low_wmark_pages(z) ((z)->low)
#define global_zone_page_state(k) (values[k])
#define global_node_page_state(k) (values[k])
#define global_node_page_state_pages(k) (values[k])
#define min(a,b) ((a)<(b)?(a):(b))
#include "original.inc"
uint64_t original_value(uint64_t f,uint64_t r,uint64_t c,uint64_t rc,uint64_t w) {
    // Split supplied aggregates into arbitrary components; unsigned sums reproduce the input.
    values[NR_FREE_PAGES]=f; totalreserve_pages=r;
    values[NR_ACTIVE_FILE]=~c; values[NR_INACTIVE_FILE]=c-~c;
    values[NR_SLAB_RECLAIMABLE_B]=~rc; values[NR_KERNEL_MISC_RECLAIMABLE]=rc-~rc;
    fixture[0].low=~w; fixture[1].low=w-~w-3; fixture[2].low=3;
    return (uint64_t)si_mem_available();
}
