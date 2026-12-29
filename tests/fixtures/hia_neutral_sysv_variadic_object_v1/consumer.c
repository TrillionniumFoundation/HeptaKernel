// SPDX-License-Identifier: GPL-2.0-only
#include "model.h"
static int check(unsigned n,uint64_t *v){pair a=call_valid(n,v),b=model(n,v);return a.sum==b.sum&&a.status==b.status;}
int main(void){
 const uint64_t edges[]={0,1,UINT64_MAX,UINT64_MAX-1,UINT64_C(1)<<63,(UINT64_C(1)<<63)-1,0x1122334455667788ULL,0x55aa55aa55aa55aaULL};
 uint64_t x=0x98134ab1679ULL;
 for(unsigned n=0;n<=8;n++){
  for(unsigned k=0;k<8;k++)for(unsigned j=0;j<8;j++){uint64_t v[8]={0};v[k]=edges[j];if(!check(n,v))return 2;}
  for(unsigned i=0;i<4096;i++){uint64_t v[8];for(unsigned j=0;j<8;j++){x^=x<<13;x^=x>>7;x^=x<<17;v[j]=x;}if(!check(n,v))return 2;}
 }
 const uint64_t bad[]={9,10,UINT64_MAX,UINT64_C(1)<<63};
 for(unsigned i=0;i<4;i++){pair v=native_hia_neutral_sysv_variadic_v1(bad[i]);if(v.sum||v.status!=1)return 2;}
 return 0;
}
