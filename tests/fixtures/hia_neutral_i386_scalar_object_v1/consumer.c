// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;
extern u32 native_hia_neutral_i386_value_v1(u32);
#ifndef MODE
#error MODE required
#endif
#ifndef IMM
#error IMM required
#endif
static u32 expected(u32 x) {
#if MODE == 0
 return x+(u32)IMM;
#else
 return x^(u32)IMM;
#endif
}
int ordinary_consume(void){
 const u32 edges[]={0,1,0xffffffffU,0x80000000U,0x7fffffffU,0xffffffffU-(u32)IMM,0xdeadbeefU,0x01020304U};
 for(unsigned i=0;i<8;i++)if(native_hia_neutral_i386_value_v1(edges[i])!=expected(edges[i]))return 2;
 u32 x=0x98134abU;
 for(unsigned i=0;i<4096;i++){
  x^=x<<13;x^=x>>17;x^=x<<5;
  if(native_hia_neutral_i386_value_v1(x)!=expected(x))return 2;
 }
 return 0;
}
