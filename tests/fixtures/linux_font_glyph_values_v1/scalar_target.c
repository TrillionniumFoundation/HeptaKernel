// SPDX-License-Identifier: GPL-2.0-only
/* Original isolated LZ4 numeric helpers on fixed supplied values, no compression state. */
typedef unsigned char U8;typedef unsigned int U32;typedef unsigned long long U64;typedef __SIZE_TYPE__ size_t;
#define FORCE_INLINE inline
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#define CONFIG_64BIT_USE (__SIZEOF_POINTER__==8)
#if __SIZEOF_POINTER__ == 8
#define CONFIG_64BIT
#endif
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define __LITTLE_ENDIAN
#endif
_Static_assert(sizeof(U32)==4&&sizeof(U64)==8&&sizeof(long)==TARGET_WIDTH/8,"ABI");
static size_t firstbit(size_t v){size_t n=0;while(!(v&1)){n++;v>>=1;}return n;}
static size_t lastbit(size_t v){size_t n=0;while(v>>1){n++;v>>=1;}return n;}
#define __ffs(v) firstbit(v)
#define __fls(v) lastbit(v)
#define get_unaligned(p) ({__typeof__(*(p)) x;U8 *out=(U8*)&x;const U8 *in=(const U8*)(p);for(unsigned i=0;i<sizeof(x);i++)out[i]=in[i];x;})
typedef _Bool bool;
#define EXPORT_SYMBOL_GPL(x)
static void *memset(void *dst,int value,size_t n){U8 *p=(U8*)dst;for(size_t i=0;i<n;i++)p[i]=(U8)value;return dst;}
#include "parts.inc"
extern const U8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);}
static U64 le64(const U8*p){return (U64)le32(p)|((U64)le32(p+4)<<32);}
static int evaluate(void){
 const U8*p=rows_begin;
 for(unsigned i=0;i<ROWS;i++){
  U32 w=le32(p),h=le32(p+4),x=le32(p+8),y=le32(p+12),pitch=le32(p+16),bit=0;
  if(font_glyph_pitch(w)!=le32(p+20)||font_glyph_size(w,h)!=le32(p+24)||font_glyph_bit_pitch(w)!=le32(p+28)||__font_glyph_pos(x,y,pitch,&bit)!=le32(p+32)||bit!=le32(p+36))return 2;
  p+=40;
 }
 return p==rows_end?0:3;
}
#if defined(__x86_64__) || defined(__i386__)
__attribute__((force_align_arg_pointer))
#endif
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
