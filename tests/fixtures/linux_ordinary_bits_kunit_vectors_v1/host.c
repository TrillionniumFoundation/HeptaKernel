/* SPDX-License-Identifier: GPL-2.0+ */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <dlfcn.h>
#include <assert.h>
#include <limits.h>
typedef uint8_t u8;typedef uint16_t u16;typedef uint32_t u32;typedef unsigned long long u64;typedef __uint128_t u128;
_Static_assert(sizeof(unsigned long)*CHAR_BIT==64,"LP64");
#define __BITS_PER_LONG 64
#define __BITS_PER_LONG_LONG 64
#define CONFIG_ARCH_SUPPORTS_INT128 1
#define U8_MAX UINT8_MAX
#define U16_MAX UINT16_MAX
#define U32_MAX UINT32_MAX
#define U64_MAX UINT64_MAX
#undef static_assert
#define static_assert(x) _Static_assert((x),#x)
#include "force.inc"
#include "compile_assert.inc"
#include "build_bug.inc"
#include "constexpr.inc"
#include "signed.inc"
#include "const_true.inc"
#include "type_max.inc"
#include "uapi_const.inc"
#define _UL(x) _AC(x,UL)
#include "uapi_ull.inc"
#include "vdso_ull.inc"
#include "bit_ull.inc"
#include "bits_width.inc"
#include "genmask.inc"
#include "uapi-bits.h"
#include "original_static.inc"
struct kunit {uint64_t asserts,failures;};
#define KUNIT_EXPECT_EQ(t,a,b) do{(t)->asserts++;if((u128)(a)!=(u128)(b))(t)->failures++;}while(0)
#ifndef ORIGINAL
typedef uint64_t(*op)(uint64_t,uint64_t,uint64_t);static op mask64,mask128;
static uint64_t calls64,calls128;
static uint64_t mask(unsigned w,unsigned h,unsigned l){calls64++;return mask64(w,h,l);}
static u128 maskwide(unsigned h,unsigned l){
    calls128+=2;u128 lo=mask128(0,h,l),hi=mask128(1,h,l);
#ifdef WRONG_UPPER_ROUTE
    hi=lo;
#endif
    return (hi<<64)|lo;
}
#undef __GENMASK
#undef __GENMASK_ULL
#undef GENMASK
#undef GENMASK_ULL
#undef GENMASK_U8
#undef GENMASK_U16
#undef GENMASK_U32
#undef GENMASK_U64
#undef GENMASK_U128
#define __GENMASK(h,l) ((unsigned long)mask(64,h,l))
#define __GENMASK_ULL(h,l) ((unsigned long long)mask(64,h,l))
#define GENMASK(h,l) ((unsigned long)mask(64,h,l))
#define GENMASK_ULL(h,l) ((unsigned long long)mask(64,h,l))
#define GENMASK_U8(h,l) ((u8)mask(8,h,l))
#define GENMASK_U16(h,l) ((u16)mask(16,h,l))
#define GENMASK_U32(h,l) ((u32)mask(32,h,l))
#define GENMASK_U64(h,l) ((u64)mask(64,h,l))
#define GENMASK_U128(h,l) maskwide(h,l)
#endif
#ifdef ALTERED_EXPECTATION
#include "mutant.inc"
#else
#include "numeric_body.inc"
#endif
int main(int argc,char **argv){
#ifdef ORIGINAL
    (void)argv;assert(argc==1);
#else
    assert(argc==2);void*lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);
    mask64=(op)dlsym(lib,"native_linux_mask_interval_value_v1");mask128=(op)dlsym(lib,"native_linux_mask_interval128_value_v1");assert(mask64&&mask128);
#endif
    struct {const char *name;void(*fn)(struct kunit*);} tests[]={
        {"__genmask_test",__genmask_test},{"__genmask_ull_test",__genmask_ull_test},{"genmask_test",genmask_test},
        {"genmask_ull_test",genmask_ull_test},{"genmask_u128_test",genmask_u128_test},{"genmask_input_check_test",genmask_input_check_test},
    };
    uint64_t bad=0,tot=0;printf("{\"tests\":{");
    for(unsigned i=0;i<sizeof(tests)/sizeof(tests[0]);i++){
        struct kunit t={0};tests[i].fn(&t);printf("%s\"%s\":{\"assertions\":%llu,\"failures\":%llu}",i?",":"",tests[i].name,(unsigned long long)t.asserts,(unsigned long long)t.failures);
        bad+=t.failures;tot+=t.asserts;
    }
    printf("},\"assertions\":%llu,\"failures\":%llu",(unsigned long long)tot,(unsigned long long)bad);
#ifndef ORIGINAL
    printf(",\"native_calls\":[%llu,%llu]",(unsigned long long)calls64,(unsigned long long)calls128);assert(!dlclose(lib));
#endif
    printf("}\n");return bad?1:0;
}
