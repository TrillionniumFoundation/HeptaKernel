// SPDX-License-Identifier: GPL-2.0-only
/* Only ordinary supplied local bytes, original prefix-length numerical comparison. */
typedef unsigned char U8;typedef unsigned char BYTE;typedef unsigned short U16;typedef unsigned int U32;typedef unsigned long long U64;typedef __SIZE_TYPE__ size_t;
#define FORCE_INLINE inline
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#define STEPSIZE sizeof(size_t)
#define likely(v) (v)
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
#include "parts.inc"
extern const U8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);}
static U8 a[4140],b[4140];
static int evaluate(void){
 const U8*p=rows_begin;
 for(unsigned k=0;k<ROWS;k++){
    unsigned len=le32(p),first=le32(p+4),seed=le32(p+8),off=p[12],off2=p[13],expected=le32(p+14);
    if(len>4096||first>len||off>7||off2>7)return 3;
    U8*x=a+16+off,*y=b+16+off2;
    for(unsigned i=0;i<sizeof(a);i++){a[i]=0xa5;b[i]=0x73;}
    for(unsigned i=0;i<len;i++){x[i]=(U8)(seed+i*53+(i>>2)*17);y[i]=x[i];}
    if(first<len)y[first]^=1;
    if(LZ4_count(x,y,x+len)!=expected)return 2;
    for(unsigned i=0;i<16+off;i++)if(a[i]!=0xa5)return 3;
    for(unsigned i=16+off+len;i<sizeof(a);i++)if(a[i]!=0xa5)return 3;
    for(unsigned i=0;i<16+off2;i++)if(b[i]!=0x73)return 3;
    for(unsigned i=16+off2+len;i<sizeof(b);i++)if(b[i]!=0x73)return 3;
    p+=18;
 }
 return p==rows_end?0:3;
}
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
