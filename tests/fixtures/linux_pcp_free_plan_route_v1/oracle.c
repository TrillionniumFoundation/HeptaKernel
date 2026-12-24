// SPDX-License-Identifier: GPL-2.0-only
// Exact copied numeric caller tail, stops before any page or bulk free.
#include "../linux_nr_pcp_free_v1/oracle.c"
#define __bitwise
#define __force
#define BIT(n) (1UL<<(n))
#include "fpi_t.inc"
#include "nolock.inc"
static struct {uint64_t action,amount,threshold;} observed;
static int capture_high(struct per_cpu_pages *pcp,struct zone *zone,int batch,bool free_high){
    int v=nr_pcp_high(pcp,zone,batch,free_high);observed.action=1;observed.threshold=(uint64_t)v;return v;
}
static int capture_free(struct per_cpu_pages *pcp,int batch,int high,bool free_high){
    int v=nr_pcp_free(pcp,batch,high,free_high);observed.action=2;observed.amount=(uint64_t)v;return v;
}
#define nr_pcp_high capture_high
#define nr_pcp_free capture_free
static bool original_prefix(struct zone *zone,struct per_cpu_pages *pcp,int batch,bool free_high,fpi_t fpi_flags){
    int high,to_free;
#include "decision.inc"
    (void)to_free;return true;
}
#undef nr_pcp_high
#undef nr_pcp_free
uint64_t original_route(const unsigned char *p,size_t bytes,uint64_t nolock,uint64_t mode){
    (void)bytes;
    struct per_cpu_pages local={.high=(int)read64(p+8),.high_min=(int)read64(p+16),.high_max=(int)read64(p+24),.batch=(int)read64(p+32),.free_count=(short)read64(p+40),.count=(int)read64(p+48)};
    struct zone z={.flags=((read64(p+64)&1)<<ZONE_RECLAIM_ACTIVE)|((read64(p+72)&1)<<ZONE_BELOW_HIGH)};
    memset(&observed,0,sizeof(observed));
    (void)original_prefix(&z,&local,local.batch,read64(p+56),nolock?FPI_NOLOCK:0);
    return mode==0?observed.action:mode==1?observed.amount:mode==2?observed.threshold:1;
}
