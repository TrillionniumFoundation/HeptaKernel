// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;typedef unsigned long long u64;
static u32 model_scalar(u32 x){
#if SCENARIO==0
 return x+17U;
#else
 return x^0x01020304U;
#endif
}
static u32 model_binary(u32 x,u32 y){
#if SCENARIO==0
 return x*y;
#else
 unsigned k=y&31U;return (x<<k)|(x>>((32U-k)&31U));
#endif
}
static u32 model_chain(u32 x){
#if SCENARIO==0
 return ((x+17U)^0xffffffffU)-7U;
#else
 return ((x|0x80000000U)&0x7fffffffU)+3U;
#endif
}
static u32 model_branch(u32 x){
#if SCENARIO==0
 return x<42U?x+17U:x^0xffffffffU;
#else
 return x<0x80000000U?x-7U:x|0x100U;
#endif
}
static u64 model_loop(u32 x,u32 n){
 if(n>16)return (u64)1<<32;
 for(unsigned i=0;i<n;i++){
#if SCENARIO==0
  x=(x+17U)^0xffffffffU;
#else
  x=(x^0x12345678U)+1U;
#endif
 }
 return x;
}
static u32 model_call(u32 x){
#if SCENARIO==0
 return model_chain(x)^0x12345678U;
#else
 return model_chain(x)^0xffffffffU;
#endif
}
static u32 model_data(u32 x){
 if(x>=256)return 256;
#if SCENARIO==0
 return x;
#else
 return (x*37U+11U)&255U;
#endif
}
