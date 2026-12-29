// SPDX-License-Identifier: GPL-2.0-only
#include "model.h"
extern u32 native_hia_neutral_i386_value_v1(u32);
extern u32 native_hia_neutral_i386_binary_v1(u32,u32);
extern u32 native_hia_neutral_i386_chain_v1(u32);
extern u32 native_hia_neutral_i386_branch_v1(u32);
extern u64 native_hia_neutral_i386_loop_v1(u32,u32);
extern u32 native_hia_neutral_i386_call_v1(u32);
extern u32 native_hia_neutral_i386_dataref_v1(u32);
static int check(u32 x,u32 y,u32 n,u32 idx){
 if(native_hia_neutral_i386_value_v1(x)!=model_scalar(x))return 2;
 if(native_hia_neutral_i386_binary_v1(x,y)!=model_binary(x,y))return 3;
 if(native_hia_neutral_i386_chain_v1(x)!=model_chain(x))return 4;
 if(native_hia_neutral_i386_branch_v1(x)!=model_branch(x))return 5;
 if(native_hia_neutral_i386_loop_v1(x,n)!=model_loop(x,n))return 6;
 if(native_hia_neutral_i386_call_v1(x)!=model_call(x))return 7;
 if(native_hia_neutral_i386_dataref_v1(idx)!=model_data(idx))return 8;
 return 0;
}
int ordinary_consume(void){
 const u32 edges[]={0,1,41,42,43,0xffffffffU,0x80000000U,0x7fffffffU,255,256,17,0x01020304U};
 for(unsigned i=0;i<12;i++){int rc=check(edges[i],edges[11-i],i%18,edges[i]);if(rc)return rc;}
 u32 x=0x98134abU,y=0x178711aU;
 for(unsigned i=0;i<4096;i++){
  x^=x<<13;x^=x>>17;x^=x<<5;y^=y<<13;y^=y>>17;y^=y<<5;
  int rc=check(x,y,i%19==18?0xffffffffU:i%19,(i&1)?x:x&255U);if(rc)return rc;
 }
 for(unsigned i=0;i<256;i++)if(native_hia_neutral_i386_dataref_v1(i)!=model_data(i))return 8;
 return 0;
}
