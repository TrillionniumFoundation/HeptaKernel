// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous reverse ASCII scratch values, not actual formatting or kernel state. */
typedef unsigned char U8;typedef unsigned int U32;typedef unsigned long long U64;
typedef unsigned short u16;typedef U64 u64;typedef U64 uint64_t;typedef U32 uint32_t;
_Static_assert(sizeof(int)==4&&sizeof(long)==TARGET_WIDTH/8,"ABI");
#define __force
#define noinline_for_stack __attribute__((noinline))
#define cpu_to_le16(x) ((u16)(x))
typedef __SIZE_TYPE__ size_t;typedef unsigned char u8;typedef _Bool bool;
#define true 1
#define false 0
#define NULL ((void*)0)
#define __visible
#define __must_check
#define BITS_PER_LONG TARGET_WIDTH
#define __kernel_size_t size_t
#include "parts.inc"
extern const U8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);}
static U64 le64(const U8*p){return (U64)le32(p)|((U64)le32(p+4)<<32);}
static int evaluate(void){
 const U8 *p=rows_begin;
 for(unsigned k=0;k<ROWS;k++,p+=152){
  unsigned kind=le32(p),meta=le32(p+4),n=meta&255,off=meta>>8;
  U64 value=le64(p+8),want=le64(p+80);
  _Alignas(8) unsigned char backing[96];for(unsigned i=0;i<96;i++)backing[i]=0x73;
  unsigned char*d=backing+8+off;for(unsigned i=0;i<64;i++)d[i]=p[16+i];
  U64 got;
  if(kind==0)got=mem_is_zero(d,n);
  else if(kind==1)got=(unsigned char*)memset_l((unsigned long*)d,(unsigned long)value,n)-d;
  else if(kind==2)got=(unsigned char*)strstrip((char*)d)-d;
  else return 4;
  if(got!=want)return 2;
  for(unsigned i=0;i<64;i++)if(d[i]!=p[88+i])return 2;
  for(unsigned char*q=backing;q<d;q++)if(*q!=0x73)return 2;
  for(unsigned char*q=d+64;q<backing+96;q++)if(*q!=0x73)return 2;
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
