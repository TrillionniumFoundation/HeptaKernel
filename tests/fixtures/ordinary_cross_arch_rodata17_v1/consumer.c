/* Fixed neutral read-only 17-byte value witness; no actual Linux data. */
#include "pattern.h"
typedef unsigned char U8;
#if defined(TARGET_A64)
extern const U8 __ordinary_rodata[17];
#define DATA __ordinary_rodata
#elif defined(TARGET_SPARC)
extern const U8 __ordinary_sparc_data[17];
#define DATA __ordinary_sparc_data
#else
extern const U8 __ordinary_small_a[17];
#define DATA __ordinary_small_a
#endif
static unsigned char transcript[17];
static int write_transcript(U8 *p,unsigned n) {
#ifdef TARGET_A64
    register unsigned long x0 __asm__("x0")=1;
    register U8 *x1 __asm__("x1")=p;
    register unsigned long x2 __asm__("x2")=n;
    register unsigned long x8 __asm__("x8")=64;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x1),"r"(x2),"r"(x8) : "memory","cc");
    return x0==n?0:3;
#elif defined(TARGET_SPARC)
    register unsigned long fd __asm__("o0")=1;
    register U8 *buf __asm__("o1")=p;
    register unsigned long len __asm__("o2")=n;
    register unsigned long nr __asm__("g1")=4;
    __asm__ volatile("ta 0x6d" : "+r"(fd) : "r"(buf),"r"(len),"r"(nr) : "memory","cc");
    return fd==n?0:3;
#else
    unsigned r=4;
    __asm__ volatile("int $0x80" : "+a"(r) : "b"(1),"c"(p),"d"(n) : "memory","cc");
    return r==n?0:3;
#endif
}
int ordinary_consume(void){
    const volatile U8 *p=DATA;
    if((unsigned long)p & 31UL)return 8;
    unsigned mismatch=0;
    for(unsigned i=0;i<17;i++){
        U8 v=p[i],want=expected[i];
#ifdef WRONG_EXPECT
        if(i==16)want^=1;
#endif
        mismatch+=v!=want;
        transcript[i]=v;
    }
    return mismatch?2:write_transcript(transcript,17);
}
#ifdef TARGET_A64
__attribute__((noreturn)) void _start(void){
    register unsigned long x0 __asm__("x0")=(unsigned long)ordinary_consume();
    register unsigned long x8 __asm__("x8")=93;
    __asm__ volatile("svc 0"::"r"(x0),"r"(x8):"memory");
    __builtin_unreachable();
}
#endif
