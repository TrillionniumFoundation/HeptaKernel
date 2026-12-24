// SPDX-License-Identifier: GPL-2.0-only
// Actual original PCP order/index helpers, ordinary scalar ABI only.
#include <stdint.h>
#include <stdbool.h>
#define CONFIG_PAGE_SHIFT 12
#define CONFIG_PGTABLE_HAS_HUGE_LEAVES 1
#ifdef CONFIG_TRANSPARENT_HUGEPAGE
#define IS_ENABLED(x) 1
#else
#define IS_ENABLED(x) 0
#endif
#include "page_shift.inc"
#include "x86_pmd_shift.inc"
#include "huge_mm_pmd.inc"
#include "mmzone_pcp_constants.inc"
#include "page_alloc_pcp_functions.inc"
uint64_t linux_pcp_oracle(unsigned mode,uint64_t a,uint64_t b){
    if(mode==0)return pcp_allowed_order((unsigned int)a);
    if(mode==1)return order_to_pindex((int)a,(int)b);
    if(mode==2)return pindex_to_order((unsigned int)a);
    if(mode==3){
        if(!pcp_allowed_order((unsigned int)b))return UINT64_MAX-1;
        return order_to_pindex((int)a,(int)b);
    }
    if(a>=NR_PCP_LISTS)return UINT64_MAX;
    return pindex_to_order((unsigned int)a);
}
