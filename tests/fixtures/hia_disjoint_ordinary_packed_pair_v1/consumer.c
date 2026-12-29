// SPDX-License-Identifier: GPL-2.0-only
/* Synthetic ordinary reference ABI only; not any Linux function. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
extern uint64_t native_hia_ordinary_packed_pair_v1(const void*,size_t,void*,size_t);
extern uint64_t native_hia_ordinary_packed_pair_consumer_v1(const void*,size_t,void*,size_t);
extern const unsigned char rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
struct pair {uint64_t sum,mix;};
__attribute__((noinline,noclone,noipa))
struct pair baseline8(uint64_t a,uint64_t b,uint64_t c,uint64_t d,uint64_t e,uint64_t f,uint64_t g,uint64_t h)
{
 struct pair p={a+b+c+d+e+f+g+h,a^(b*2)^(c*3)^(d*4)^(e*5)^(f*6)^(g*7)^(h*8)};
 return p;
}
static uint64_t le64(const unsigned char*p){uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)p[i]<<(8*i);return v;}
typedef uint64_t (*packed_t)(const void*,size_t,void*,size_t);
int main(void)
{
 const unsigned char *p=rows_begin;
 for(unsigned row=0;row<ROWS;row++,p+=80){
  uint64_t v[8];for(unsigned i=0;i<8;i++)v[i]=le64(p+8*i);
  struct pair reference=baseline8(v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7]);
  if(reference.sum!=le64(p+64)||reference.mix!=le64(p+72))return 2;
  packed_t f[]={native_hia_ordinary_packed_pair_v1,native_hia_ordinary_packed_pair_consumer_v1};
  for(unsigned k=0;k<2;k++){
   unsigned char input[96],out[48];
   memset(input,0x73,16);memcpy(input+16,p,64);memset(input+80,0x8c,16);memset(out,0xc1,16);memset(out+16,0xa5,16);memset(out+32,0x9d,16);
   if(f[k](input+16,64,out+16,16)!=16||memcmp(out+16,p+64,16)||memcmp(input+16,p,64))return 3;
   for(unsigned j=0;j<16;j++)if(input[j]!=0x73||input[80+j]!=0x8c||out[j]!=0xc1||out[32+j]!=0x9d)return 4;
  }
 }
 return p==rows_end?0:5;
}
