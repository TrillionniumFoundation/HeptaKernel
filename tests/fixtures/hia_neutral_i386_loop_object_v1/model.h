// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;
typedef unsigned long long u64;
#include "program.h"
static u64 evaluate(u32 x,u32 n){
 if(n>16)return (u64)1<<32;
 for(u32 j=0;j<n;j++)for(unsigned i=0;i<count;i++){
  u32 v=records[i].value;
  switch(records[i].tag){
   case 0:x+=v;break;
   case 1:x^=v;break;
   case 2:x&=v;break;
   case 3:x|=v;break;
   case 4:x-=v;break;
   default:return 0;
  }
 }
 return x;
}
