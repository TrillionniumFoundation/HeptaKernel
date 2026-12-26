/* Ordinary local numeric and assertion fixture. No kernel framework. */
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>
#ifndef FREESTANDING
#include <stdio.h>
#include <inttypes.h>
#endif
typedef unsigned char u8;typedef signed char s8;
typedef unsigned short u16;typedef short s16;
typedef unsigned int u32;typedef int s32;
typedef unsigned long long u64;typedef long long s64;
#define U8_MAX ((u8)255)
#define U16_MAX ((u16)65535)
#define U32_MAX ((u32)0xffffffffU)
#define U64_MAX ((u64)0xffffffffffffffffULL)
#define S8_MAX ((s8)127)
#define S8_MIN ((s8)(-128))
#define S16_MAX ((s16)32767)
#define S16_MIN ((s16)(-32768))
#define S32_MAX ((s32)2147483647)
#define S32_MIN ((s32)(-2147483647-1))
#define S64_MAX ((s64)9223372036854775807LL)
#define S64_MIN ((s64)(-9223372036854775807LL-1))
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define __must_check
#define unlikely(x) (x)
struct kunit {unsigned ignored;};
struct fixture_record {
    unsigned groups, arithmetic_rows, shift_rows, assertions, failures, traces, native_calls;
    uint64_t digest;
};
static struct fixture_record rec={0,0,0,0,0,0,0,UINT64_C(14695981039346656037)};
static inline void mix(uint64_t x){rec.digest=(rec.digest^x)*UINT64_C(1099511628211);}
static inline void expect(bool same){rec.assertions++;if(!same)rec.failures++;}
#define KUNIT_EXPECT_EQ_MSG(test,a,b,...) do{(void)(test);__auto_type _fa=(a);__auto_type _fb=(b);expect(_fa==_fb);}while(0)
#define KUNIT_EXPECT_TRUE_MSG(test,a,...) do{(void)(test);expect(!!(a));}while(0)
#define kunit_skip(test,reason) do{(void)(test);(void)(reason);rec.failures++;}while(0)
static void fixture_info(struct kunit *t,const char *fmt,...){
    (void)t;va_list args;va_start(args,fmt);
    if(fmt[0]=='%'&&fmt[1]=='z'&&fmt[2]=='u')rec.arithmetic_rows+=(unsigned)va_arg(args,size_t);
    else if(fmt[0]=='%'&&fmt[1]=='d')rec.shift_rows+=(unsigned)va_arg(args,int);
    va_end(args);
}
#define kunit_info(test,fmt,...) fixture_info(test,fmt,##__VA_ARGS__)
#define TC(x) _Generic((x),unsigned char:0,unsigned short:1,unsigned int:2,unsigned long:sizeof(unsigned long)==8?3:2,unsigned long long:3,signed char:4,short:5,int:6,long:sizeof(long)==8?7:6,long long:7)
static inline void fixture_trace(unsigned op,unsigned a,unsigned b,unsigned d,uint64_t x,uint64_t y,uint64_t value,bool flag){
#ifndef FREESTANDING
    printf("T %u %u %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %u\n",op,a,b,d,x,y,value,(unsigned)flag);
#endif
    rec.traces++;mix(op);mix(a);mix(b);mix(d);mix(x);mix(y);mix(value);mix(flag);
}
#define KUNIT_EXPECT_EQ(test,a,b) KUNIT_EXPECT_EQ_MSG(test,a,b,"")
#define KUNIT_EXPECT_TRUE(test,a) KUNIT_EXPECT_TRUE_MSG(test,a,"")
