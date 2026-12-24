// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous reverse ASCII scratch values, not actual formatting or kernel state. */
typedef unsigned char U8;typedef unsigned int U32;typedef unsigned long long U64;
typedef unsigned short u16;typedef U64 u64;
_Static_assert(sizeof(int)==4&&sizeof(long)==TARGET_WIDTH/8,"ABI");
#define __force
#define noinline_for_stack __attribute__((noinline))
#define cpu_to_le16(x) ((u16)(x))
#include "parts.inc"
extern const U8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);}
static int evaluate(void){
 const U8*p=rows_begin;
 for(unsigned k=0;k<ROWS;k++,p+=24){
  unsigned n=le32(p),mode=p[4],want=p[5];
  _Alignas(2) unsigned char dst[18];for(unsigned i=0;i<18;i++)dst[i]=0xa5;
  char *s=(char*)dst+2;unsigned got;
  if(mode==0)got=(unsigned)(put_dec_trunc8(s,n)-s);
#if TARGET_WIDTH == 64
  else if(mode==1)got=(unsigned)(put_dec_full8(s,n)-s);
#else
  else if(mode==2){put_dec_full4(s,n);got=4;}
#endif
  else return 4;
  if(got!=want)return 2;
  for(unsigned i=0;i<18;i++)if(dst[i]!=p[6+i])return 2;
 }
 return p==rows_end?0:3;
}
__attribute__((force_align_arg_pointer)) void _start(void){
 int result=evaluate();
#if defined(__sparc__) && TARGET_WIDTH == 64
 register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");
#elif defined(__sparc__)
 register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=result;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");
#elif defined(__i386__)
 __asm__ volatile("int $0x80"::"a"(1),"b"(result):"memory");
#elif defined(__x86_64__)
 __asm__ volatile("syscall"::"a"(60),"D"((long)result):"rcx","r11","memory");
#endif
 __builtin_unreachable();
}
