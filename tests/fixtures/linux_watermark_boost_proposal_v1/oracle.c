// SPDX-License-Identifier: GPL-2.0-only
// Original body in a local snapshot only. Type-equal min/max evaluate once.
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
_Static_assert(sizeof(unsigned long)==8 && sizeof(int)==4,"original x86-64 integer widths");
#define __read_mostly
#define min(x,y) ({ __auto_type aa=(x); __auto_type bb=(y); aa<bb?aa:bb; })
#define max(x,y) ({ __auto_type aa=(x); __auto_type bb=(y); aa>bb?aa:bb; })
static unsigned pageblock_order;
static bool kdump;
static bool is_kdump_kernel(void){return kdump;}
static long atomic_long_read(const long *p){return *p;}
#include "wm_enum.inc"
struct zone { unsigned long _watermark[NR_WMARK], watermark_boost; long managed_pages; };
#include "factor.inc"
#include "block.inc"
#include "mult_frac.inc"
#include "accessor.inc"
#include "boost.inc"
static uint64_t invoke(uint64_t f,uint64_t d,uint64_t b,uint64_t m,uint64_t h,uint64_t c,bool result){
    watermark_boost_factor=(int)f; kdump=d;pageblock_order=b;
    struct zone z={._watermark={[WMARK_HIGH]=h},.watermark_boost=c,.managed_pages=(long)m};
    bool ok=boost_watermark(&z);
    return result?z.watermark_boost:ok;
}
uint64_t original_decision(uint64_t f,uint64_t d,uint64_t b,uint64_t m,uint64_t h,uint64_t c){return invoke(f,d,b,m,h,c,false);}
uint64_t original_value(uint64_t f,uint64_t d,uint64_t b,uint64_t m,uint64_t h,uint64_t c){return invoke(f,d,b,m,h,c,true);}
#include "kswapd.inc"
enum { ZONE_BOOSTED_WATERMARK };
struct local_proposal { bool would_mark; };
static void set_bit(unsigned bit,struct local_proposal *p){if(bit==ZONE_BOOSTED_WATERMARK)p->would_mark=true;}
/* The original branch is evaluated solely in a disposable local snapshot.
 * The field named flags below is a fixture boolean proposal, not a zone flag. */
struct caller_snapshot { unsigned long _watermark[NR_WMARK], watermark_boost; long managed_pages; struct local_proposal flags; };
static bool caller_boost(struct caller_snapshot *s){
    struct zone z={._watermark={[WMARK_HIGH]=s->_watermark[WMARK_HIGH]},.watermark_boost=s->watermark_boost,.managed_pages=s->managed_pages};
    return boost_watermark(&z);
}
#define boost_watermark caller_boost
uint64_t original_would_mark(uint64_t f,uint64_t d,uint64_t b,uint64_t m,uint64_t h,uint64_t c,unsigned alloc_flags){
    watermark_boost_factor=(int)f; kdump=d;pageblock_order=b;
    struct caller_snapshot local={._watermark={[WMARK_HIGH]=h},.watermark_boost=c,.managed_pages=(long)m};
    struct caller_snapshot *zone=&local;
#include "caller.inc"
    return zone->flags.would_mark;
}
#undef boost_watermark
