// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;
#include "program.h"
static u32 evaluate(u32 x){
 for(unsigned i=0;i<count;i++){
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
