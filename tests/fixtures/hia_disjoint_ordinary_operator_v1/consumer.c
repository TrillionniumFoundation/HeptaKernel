// SPDX-License-Identifier: GPL-2.0-only
/* Synthetic scalar compiler oracle; no actual kernel code. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <limits.h>
extern uint64_t native_hia_ordinary_u8_arithmetic_v1(uint64_t,uint64_t);
extern uint64_t native_hia_ordinary_u8_compare_v1(uint64_t,uint64_t);
extern uint64_t native_hia_ordinary_u8_shiftdiv_v1(uint64_t,uint64_t);
extern uint64_t native_hia_ordinary_i64_wrap_compare_v1(int64_t,int64_t);
extern int64_t native_hia_ordinary_i64_div_v1(int64_t,int64_t);
extern uint64_t native_hia_ordinary_u64_shift_v1(uint64_t,uint64_t);
extern const unsigned char rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static uint64_t le64(const unsigned char*p){uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)p[i]<<(8*i);return v;}
static int64_t signed64(uint64_t v){return v<=INT64_MAX?(int64_t)v:-1-(int64_t)(~v);}
static int check_u8(uint64_t raw_a,uint64_t raw_b)
{
 uint8_t a=(uint8_t)raw_a,b=(uint8_t)raw_b;
 uint64_t r=(uint64_t)(uint8_t)(a+b)|((uint64_t)(uint8_t)(a-b)<<8)|((uint64_t)(uint8_t)(a*b)<<16)|((uint64_t)(uint8_t)(a&b)<<24)|((uint64_t)(uint8_t)(a|b)<<32)|((uint64_t)(uint8_t)(a^b)<<40);
 #ifdef WRONG_EXPECTED
 r^=1;
 #endif
 uint64_t cmp=(a==b)|((uint64_t)(a!=b)<<1)|((uint64_t)(a<b)<<2)|((uint64_t)(a<=b)<<3)|((uint64_t)(a>b)<<4)|((uint64_t)(a>=b)<<5);
 unsigned c=b&7;uint64_t sd=(uint8_t)(a<<c)|((uint64_t)(a>>c)<<8)|((uint64_t)(b?a/b:255)<<16);
 return native_hia_ordinary_u8_arithmetic_v1(raw_a,raw_b)==r&&native_hia_ordinary_u8_compare_v1(raw_a,raw_b)==cmp&&native_hia_ordinary_u8_shiftdiv_v1(raw_a,raw_b)==sd;
}
int main(int argc,char **argv)
{
 (void)argv;
 for(unsigned a=0;a<256;a++)for(unsigned b=0;b<256;b++)if(!check_u8(a,b))return 2;
 const unsigned char *p=rows_begin;
 for(unsigned i=0;i<ROWS;i++,p+=16){
  uint64_t a=le64(p),b=le64(p+8);int64_t sa=signed64(a),sb=signed64(b);
  if(!check_u8(a,b))return 3;
  uint64_t w=(a+b)^(a-b)^(a*b)^((uint64_t)(sa<sb)<<63);
  if(native_hia_ordinary_i64_wrap_compare_v1(sa,sb)!=w)return 4;
  if(sb!=0&&!(sa==INT64_MIN&&sb==-1)&&native_hia_ordinary_i64_div_v1(sa,sb)!=sa/sb)return 5;
  if(native_hia_ordinary_u64_shift_v1(a,b&63)!=(a<<(b&63)))return 6;
 }
 if(argc>1)return 7; /* explicit harness wrong expectation control */
 return p==rows_end?0:8;
}
