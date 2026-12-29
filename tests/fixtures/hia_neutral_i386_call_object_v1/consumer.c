// SPDX-License-Identifier: GPL-2.0-only
#include "model.h"
extern u32 native_hia_neutral_i386_call_v1(u32);
int ordinary_consume(void){
 const u32 edges[]={0,1,0xffffffffU,0x80000000U,0x7fffffffU,0xdeadbeefU,0x01020304U,0x5555aaaaU};
 for(unsigned i=0;i<8;i++)if(native_hia_neutral_i386_call_v1(edges[i])!=(evaluate(edges[i])^(u32)IMM))return 2;
 for(unsigned i=0;i<256;i++)if(native_hia_neutral_i386_call_v1(i)!=(evaluate(i)^(u32)IMM))return 2;
 u32 x=0x98134abU;
 for(unsigned i=0;i<1024;i++){x^=x<<13;x^=x>>17;x^=x<<5;if(native_hia_neutral_i386_call_v1(x)!=(evaluate(x)^(u32)IMM))return 2;}
 return 0;
}
