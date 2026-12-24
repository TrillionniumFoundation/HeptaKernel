// SPDX-License-Identifier: GPL-2.0-only
// Original complete matrix calculation and original total-reserve callback
// execute only in inherited private local arrays, never live sysctl or trace.
#include <stdbool.h>
#include "../linux_totalreserve_pages_v1/oracle.c"
#include "ratio.inc"
#define trace_mm_setup_per_zone_lowmem_reserve(zone,upper,reserve) ((void)(zone),(void)(upper),(void)(reserve))
#include "setup.inc"
uint64_t original_matrix(const unsigned char *p,size_t bytes){
    (void)bytes;size_t mode=read64(p),i=read64(p+16),j=read64(p+24);
    memset(nodes,0,sizeof(nodes));count=1;totalreserve_pages=0;
    for(size_t k=0;k<MAX_NR_ZONES;k++){
        nodes[0].node_zones[k].managed_pages=(long)read64(p+32+8*k);
        sysctl_lowmem_reserve_ratio[k]=(int)read64(p+72+8*k);
        for(size_t q=0;q<MAX_NR_ZONES;q++)
            nodes[0].node_zones[k].lowmem_reserve[q]=(long)read64(p+112+8*(5*k+q));
    }
    setup_per_zone_lowmem_reserve();
    return mode?1:(uint64_t)nodes[0].node_zones[i].lowmem_reserve[j];
}
