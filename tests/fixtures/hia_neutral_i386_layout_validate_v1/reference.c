// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
uint64_t neutral_layout(uint32_t c,uint32_t h,uint32_t d){
 const uint32_t a[3]={c,h,d},n[3]={21,85,26};
 for(unsigned i=0;i<3;i++)if(a[i]<192||a[i]>1024-n[i]||(a[i]&15))return UINT64_C(1)<<63;
 for(unsigned i=0;i<3;i++)for(unsigned j=i+1;j<3;j++)if(a[i]+n[i]>a[j]&&a[j]+n[j]>a[i])return UINT64_C(1)<<63;
 return (uint64_t)c|((uint64_t)h<<16)|((uint64_t)d<<32);
}
