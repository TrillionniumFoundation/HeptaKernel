// SPDX-License-Identifier: GPL-2.0-only
// Exact original function on private scalar values, no actual free operation.
#include "../linux_nr_pcp_high_proposal_v1/oracle.c"
/* Original __clamp runtime evaluation order on type-equal locals. The
 * original compile-time checks do not alter variable runtime bounds. */
#define __careful_clamp(type,x,lo,hi) ({type vx=(x),vl=(lo),vh=(hi);__clamp(vx,vl,vh);})
#include "clamp_t.inc"
#include "function.inc"
uint64_t original_free(uint64_t count,uint64_t batch,uint64_t high,uint64_t free_count,uint64_t free_high,uint64_t scale){
    (void)scale;
    struct per_cpu_pages local={.count=(int)count,.free_count=(short)free_count,.batch=(int)batch,.high=(int)high};
    return nr_pcp_free(&local,(int)batch,(int)high,free_high);
}
