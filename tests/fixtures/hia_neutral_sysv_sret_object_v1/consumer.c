// SPDX-License-Identifier: GPL-2.0-only
#include "model.h"
extern triple native_hia_neutral_sysv_sret_v1(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
static int check(uint64_t *v){
 triple expected=model(v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7]);
 triple actual=native_hia_neutral_sysv_sret_v1(v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7]);
 return actual.sum==expected.sum&&actual.xor_fold==expected.xor_fold&&actual.or_fold==expected.or_fold;
}
int main(void){
 const uint64_t edges[]={0,1,UINT64_MAX,UINT64_MAX-1,UINT64_C(1)<<63,(UINT64_C(1)<<63)-1,0x1122334455667788ULL,0x55aa55aa55aa55aaULL};
 for(unsigned k=0;k<8;k++)for(unsigned j=0;j<8;j++){uint64_t v[8]={0};v[k]=edges[j];if(!check(v))return 2;}
 uint64_t x=0x98134ab1679ULL;
 for(unsigned i=0;i<8192;i++){
  uint64_t v[8];for(unsigned j=0;j<8;j++){x^=x<<13;x^=x>>7;x^=x<<17;v[j]=x;}
  if(!check(v))return 2;
 }
 return 0;
}
