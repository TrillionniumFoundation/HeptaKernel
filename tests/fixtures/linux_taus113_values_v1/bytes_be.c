// SPDX-License-Identifier: GPL-2.0-only
/* Actual big-endian original deterministic value C, standalone supplied records only. */
typedef unsigned int u32;typedef unsigned char u8;typedef __SIZE_TYPE__ size_t;
struct rnd_state {u32 s1,s2,s3,s4;};
#define BITS_PER_BYTE 8
_Static_assert(__BYTE_ORDER__==__ORDER_BIG_ENDIAN__,"true BE target");
_Static_assert(sizeof(long)==TARGET_WIDTH/8,"true ABI width");
static void put_word(u32 val,void*p){u8*b=p;const u8*word=(const u8*)&val;for(unsigned i=0;i<sizeof(val);i++)b[i]=word[i];}
#define put_unaligned(v,p) put_word((v),(p))
#include "original_bodies.inc"
extern const u8 rows_begin[],rows_end[];
__asm__(".section .rodata\n.global rows_begin\n.global rows_end\nrows_begin:\n.incbin \"rows.bin\"\nrows_end:\n.previous\n");
static u32 le32(const u8*p){return (u32)p[0]|((u32)p[1]<<8)|((u32)p[2]<<16)|((u32)p[3]<<24);}
static u8 output[4128];
static int evaluate(void){
    const u8 *p=rows_begin;
    for(unsigned i=0;i<435;i++){
        unsigned n=p[16]|((unsigned)p[17]<<8);if(n>4096)return 3;
        struct rnd_state s={le32(p),le32(p+4),le32(p+8),le32(p+12)};p+=18;
        for(unsigned j=0;j<sizeof(output);j++)output[j]=0xa7;
        prandom_bytes_state(&s,output+16,n);
        if(s.s1!=le32(p)||s.s2!=le32(p+4)||s.s3!=le32(p+8)||s.s4!=le32(p+12))return 2;p+=16;
        for(unsigned j=0;j<sizeof(output);j++)if(output[j]!=(j<16||j>=16+n?0xa7:p[j-16]))return 2;
        p+=n;
    }
    return p==rows_end?0:3;
}
void _start(void){
    int answer=evaluate();
#if TARGET_WIDTH == 64
    register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=answer;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");
#else
    register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=answer;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");
#endif
    __builtin_unreachable();
}
