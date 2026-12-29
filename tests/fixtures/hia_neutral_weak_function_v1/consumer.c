// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
extern uint64_t native_hia_neutral_weak_value_v1(uint64_t);
#ifndef EXPECTED
#error EXPECTED required
#endif
int main(void) {
    const uint64_t edges[]={0,1,UINT64_MAX,UINT64_MAX-16,UINT64_MAX-28,UINT64_C(1)<<63};
    for(unsigned i=0;i<sizeof(edges)/sizeof(edges[0]);i++)
        if(native_hia_neutral_weak_value_v1(edges[i])!=edges[i]+(uint64_t)EXPECTED)return 2;
    uint64_t x=UINT64_C(0x99183f371);
    for(unsigned i=0;i<4096;i++){
        x^=x<<13;x^=x>>7;x^=x<<17;
        if(native_hia_neutral_weak_value_v1(x)!=x+(uint64_t)EXPECTED)return 2;
    }
    return 0;
}
