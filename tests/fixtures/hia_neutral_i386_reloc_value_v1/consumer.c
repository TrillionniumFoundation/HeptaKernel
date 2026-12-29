// SPDX-License-Identifier: GPL-2.0-only
typedef unsigned int u32;
extern u32 native_hia_neutral_i386_call_v1(u32);
extern u32 native_hia_neutral_i386_dataref_v1(u32);
static u32 expected_call(u32 x){return (((x+17U)^0xffffffffU)-7U)^0x12345678U;}
static u32 expected_data(u32 x){return x<256?x:256;}
int ordinary_consume(void){
 const u32 edges[]={0,1,0xffffffffU,0x80000000U,0x7fffffffU,0xdeadbeefU,0x01020304U,0x5555aaaaU};
 for(unsigned i=0;i<8;i++)if(native_hia_neutral_i386_call_v1(edges[i])!=expected_call(edges[i])||native_hia_neutral_i386_dataref_v1(edges[i])!=expected_data(edges[i]))return 2;
 for(unsigned i=0;i<256;i++)if(native_hia_neutral_i386_dataref_v1(i)!=i)return 2;
 u32 x=0x98134abU;for(unsigned i=0;i<1024;i++){x^=x<<13;x^=x>>17;x^=x<<5;if(native_hia_neutral_i386_call_v1(x)!=expected_call(x)||native_hia_neutral_i386_dataref_v1(x)!=expected_data(x))return 2;}
 return 0;
}
