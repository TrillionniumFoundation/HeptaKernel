// SPDX-License-Identifier: GPL-2.0-only
#include "model.h"
extern u32 native_hia_neutral_i386_binary_v1(u32,u32);
int ordinary_consume(void){
 const u32 edges[]={0,1,31,32,0xffffffffU,0x80000000U,0x7fffffffU,0x01020304U};
 for(unsigned i=0;i<8;i++)for(unsigned j=0;j<8;j++)
  if(native_hia_neutral_i386_binary_v1(edges[i],edges[j])!=model(edges[i],edges[j]))return 2;
 for(unsigned i=0;i<256;i++)for(unsigned j=0;j<256;j++)
  if(native_hia_neutral_i386_binary_v1(i,j)!=model(i,j))return 2;
 u32 x=0x98134abU,y=0x1679ab9U;
 for(unsigned i=0;i<4096;i++){
  x^=x<<13;x^=x>>17;x^=x<<5;y^=y<<13;y^=y>>17;y^=y<<5;
  if(native_hia_neutral_i386_binary_v1(x,y)!=model(x,y))return 2;
 }
 return 0;
}
