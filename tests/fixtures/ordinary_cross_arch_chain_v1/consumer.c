/* Ordinary freestanding user-mode value witness; stdout is a fixed test transcript. */
#include "program.h"
typedef unsigned int U32;
_Static_assert(sizeof(U32)==4,"unsigned 32-bit common domain required");
#ifdef TARGET_SPARC
_Static_assert(sizeof(unsigned long)==8,"SPARC LP64 consumer");
extern unsigned long __ordinary_sparc_chain(unsigned long);
#else
extern U32 native_hia_neutral_i386_chain_v1(U32);
#endif
static unsigned char transcript[12*VALUE_COUNT];
static void put32(unsigned char *p,U32 x){
    p[0]=(unsigned char)x;p[1]=(unsigned char)(x>>8);
    p[2]=(unsigned char)(x>>16);p[3]=(unsigned char)(x>>24);
}
static U32 oracle(U32 x,unsigned *fail){
    for(unsigned i=0;i<PROGRAM_COUNT;i++){
        unsigned op=records[i].op;U32 y=records[i].imm;
        switch(op){
         case 0:{unsigned long long w=(unsigned long long)x+y;*fail+=(w>0xffffffffULL);x=(U32)w;break;}
         case 1:x^=y;break;
         case 2:x&=y;break;
         case 3:x|=y;break;
         default:*fail+=1;break;
        }
    }
    return x;
}
static int write_transcript(unsigned char *p,unsigned n){
#ifdef TARGET_SPARC
    register unsigned long fd __asm__("o0")=1;
    register unsigned char *buf __asm__("o1")=p;
    register unsigned long len __asm__("o2")=n;
    register unsigned long nr __asm__("g1")=4;
    __asm__ volatile("ta 0x6d" : "+r"(fd) : "r"(buf),"r"(len),"r"(nr) : "memory","cc");
    return fd==(unsigned long)n?0:3;
#else
    unsigned r=4;
    __asm__ volatile("int $0x80" : "+a"(r) : "b"(1),"c"(p),"d"(n) : "memory","cc");
    return r==n?0:3;
#endif
}
int ordinary_consume(void){
    unsigned fail=0;
    for(unsigned i=0;i<VALUE_COUNT;i++){
        U32 x=values[i],e=oracle(x,&fail),v;
#ifdef TARGET_SPARC
        unsigned long w=__ordinary_sparc_chain((unsigned long)x);fail+=(w>0xffffffffUL);v=(U32)w;
#else
        v=native_hia_neutral_i386_chain_v1(x);
#endif
        fail+=v!=e;
        put32(transcript+12*i,x);put32(transcript+12*i+4,v);put32(transcript+12*i+8,e);
    }
    if(fail)return 2;
    return write_transcript(transcript,sizeof(transcript));
}
