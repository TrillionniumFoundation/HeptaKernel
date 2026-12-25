// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous reverse ASCII scratch values, not actual formatting or kernel state. */
typedef unsigned char U8;typedef unsigned int U32;typedef unsigned long long U64;
typedef unsigned short u16;typedef U64 u64;typedef U64 uint64_t;typedef U32 uint32_t;
_Static_assert(sizeof(int)==4&&sizeof(long)==TARGET_WIDTH/8,"ABI");
#define __force
#define noinline_for_stack __attribute__((noinline))
#define cpu_to_le16(x) ((u16)(x))
#define __aligned(x) __attribute__((aligned(x)))
#include "parts.inc"
extern const U8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);}
static U64 le64(const U8*p){return (U64)le32(p)|((U64)le32(p+4)<<32);}
static int evaluate(void){
 const U8 *p=rows_begin;
 for(unsigned k=0;k<ROWS;k++,p+=116){
  U64 value=le64(p);int size=(int)le32(p+8);unsigned width=le32(p+12);unsigned want=le32(p+16);
  _Alignas(2) unsigned char out[68],scratch[28];for(unsigned i=0;i<68;i++)out[i]=0xa5;for(unsigned i=0;i<28;i++)scratch[i]=0xa5;
  int rc=num_to_str((char*)out+2,size,value,width);if((unsigned)rc!=want)return 2;
  /* Independent observation of original scratch-producing helper, not hidden C local state. */
  char *d=(char*)scratch+2;
  if(value<=9)d[0]='0'+value;else (void)put_dec(d,value);
  for(unsigned i=0;i<68;i++)if(out[i]!=p[20+i])return 2;
  for(unsigned i=0;i<28;i++)if(scratch[i]!=p[88+i])return 2;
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
