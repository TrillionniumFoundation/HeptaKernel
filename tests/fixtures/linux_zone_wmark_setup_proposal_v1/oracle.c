// SPDX-License-Identifier: GPL-2.0-only
// Only the original math body on a disposable local zone value, no lock/trace.
#include <stdint.h>
#include <stdbool.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(int)==4,"x86-64 widths");
typedef unsigned long long u64;
#define CONFIG_PAGE_SHIFT 12
#define CONCAT_INNER(a,b) a##b
#define CONCAT(a,b) CONCAT_INNER(a,b)
#define __UNIQUE_ID(prefix) CONCAT(prefix,__COUNTER__)
#include "page_shift.inc"
#include "swap.inc"
#include "wm_enum.inc"
#include "mult_frac.inc"
#include "cmp.inc"
#include "max_t.inc"
#include "clamp.inc"
/* Original __clamp expression with unsigned single-evaluation locals. */
#define clamp(val,lo,hi) ({unsigned long v=(val), l=(lo), h=(hi);__clamp(v,l,h);})
#include "div64.inc"
#include "div64ul.inc"
enum {ZONE_NORMAL,ZONE_MOVABLE};
struct zone {unsigned long _watermark[NR_WMARK],watermark_boost;long managed_pages;bool highmem;int idx;};
static long atomic_long_read(const long *p){return *p;}
static bool is_highmem(const struct zone *z){return z->highmem;}
static int zone_idx(const struct zone *z){return z->idx;}
#include "managed.inc"
#include "wmark.inc"
#include "min.inc"
#include "low.inc"
#include "high.inc"
uint64_t original_setup(uint64_t mode,uint64_t minfree,uint64_t managed,uint64_t denominator,uint64_t factor,uint64_t special){
    int min_free_kbytes=(int)minfree,watermark_scale_factor=(int)factor;
    unsigned long lowmem_pages=denominator;
    struct zone local={.watermark_boost=UINT64_MAX,.managed_pages=(long)managed};
#ifdef FIXTURE_HIGHMEM
    local.highmem=special;local.idx=ZONE_NORMAL;
#else
    local.highmem=false;local.idx=special?ZONE_MOVABLE:ZONE_NORMAL;
#endif
    struct zone *zone=&local;u64 tmp;
#include "pages_min.inc"
#include "arithmetic.inc"
    return mode==5?1:mode==4?zone->watermark_boost:zone->_watermark[mode];
}
