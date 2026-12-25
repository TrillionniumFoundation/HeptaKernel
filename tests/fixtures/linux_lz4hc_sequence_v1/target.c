// SPDX-License-Identifier: GPL-2.0-only
/* Original isolated LZ4 numeric helpers on fixed supplied values, no compression state. */
typedef unsigned char U8;typedef U8 BYTE;typedef unsigned short U16;typedef unsigned int U32;typedef unsigned long long U64;typedef __SIZE_TYPE__ size_t;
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
#define put_unaligned(v,p) ({__typeof__(*(p)) x=(v); U8 *out=(U8*)(p); const U8 *in=(const U8*)&x; for(unsigned i=0;i<sizeof(x);i++)out[i]=in[i]; (void)0;})
#define put_unaligned_le16(v,p) ({U16 x=(v); U8 *out=(U8*)(p);out[0]=(U8)x;out[1]=(U8)(x>>8); (void)0;})
#include "parts.inc"
extern const U8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);}
static U64 le64(const U8*p){return (U64)le32(p)|((U64)le32(p+4)<<32);}
static U8 arena[65536+8192];static U8 out[2048];
static int evaluate(void){
    const U8*p=rows_begin;
    for(unsigned i=0;i<ROWS;i++){
        U32 lit=le32(p),ml=le32(p+4),dist=le32(p+8),limit=le32(p+12),flag=le32(p+16);
        U8 *local=arena+65536;
        for(unsigned j=0;j<1032;j++)local[j]=p[20+j];
        for(unsigned j=0;j<2048;j++)out[j]=0xa5;
        const U8 *anchor=local,*ip=local+lit,*initial_ip=ip,*match=ip-dist;
        U8 *op=out;
        int status=LZ4HC_encodeSequence(&ip,&op,&anchor,ml,match,(limitedOutput_directive)flag,out+limit);
        U64 actual=(U64)status|((U64)(op-out)<<8)|((U64)(ip-initial_ip)<<24);
        if(actual!=le64(p+1052)||(status==0?anchor!=ip:anchor!=local))return 2;
        for(unsigned j=0;j<2048;j++)if(out[j]!=p[1060+j])return 2;
        p+=3108;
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
