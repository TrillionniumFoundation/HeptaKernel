// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;
extern u32 native_hia_neutral_i386_dataref_v1(u32);
#include "expected.h"
int ordinary_consume(void){
 for(unsigned i=0;i<256;i++)if(native_hia_neutral_i386_dataref_v1(i)!=expected[i])return 2;
 const u32 invalid[]={256,257,0xffffffffU,0x80000000U};
 for(unsigned i=0;i<4;i++)if(native_hia_neutral_i386_dataref_v1(invalid[i])!=256)return 2;
 u32 x=0x98134abU;
 for(unsigned i=0;i<1024;i++){x^=x<<13;x^=x>>17;x^=x<<5;u32 v=(i&1)?x:x&255U;u32 want=v<256?expected[v]:256;if(native_hia_neutral_i386_dataref_v1(v)!=want)return 2;}
 return 0;
}
