// SPDX-License-Identifier: GPL-2.0-only
/* Original pure size-expression return bits only, never allocate or use as a real bound. */
typedef unsigned char U8;typedef unsigned int U32;typedef unsigned long long U64;typedef __SIZE_TYPE__ size_t;
_Static_assert(sizeof(int)==4&&sizeof(size_t)==TARGET_WIDTH/8,"ABI");
#include "parts.inc"
extern const U8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);}
static U64 le64(const U8*p){return (U64)le32(p)|((U64)le32(p+4)<<32);}
static int evaluate(void){const U8*p=rows_begin;for(unsigned k=0;k<ROWS;k++){size_t n=(size_t)le64(p);if((U32)LZ4_compressBound(n)!=le32(p+8))return 2;p+=12;}return p==rows_end?0:3;}
void _start(void){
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
