// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
extern uint64_t native_hia_neutral_tail_forward_v1(uint64_t);
static uint64_t expected(uint64_t x){
#if MODE==0
 return x+17;
#else
 return x^29;
#endif
}
int main(void){
 const uint64_t edges[]={0,1,UINT64_MAX,UINT64_MAX-16,UINT64_C(1)<<63,0x1122334455667788ULL};
 for(unsigned i=0;i<6;i++)if(native_hia_neutral_tail_forward_v1(edges[i])!=expected(edges[i]))return 2;
 uint64_t x=0x99183f371ULL;
 for(unsigned i=0;i<65536;i++){x^=x<<13;x^=x>>7;x^=x<<17;if(native_hia_neutral_tail_forward_v1(x)!=expected(x))return 2;}
 return 0;
}
