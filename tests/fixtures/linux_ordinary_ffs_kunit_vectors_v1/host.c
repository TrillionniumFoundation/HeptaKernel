/* SPDX-License-Identifier: GPL-2.0-only */
/* Minimal host-only numeric assertion adapter, not the kernel KUnit runtime. */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <assert.h>
#include <limits.h>
typedef unsigned long long u64;
_Static_assert(sizeof(unsigned long)*CHAR_BIT==64,"LP64 copied original profile");
#define BITS_PER_LONG 64
#define ARRAY_SIZE(a) ((int)(sizeof(a)/sizeof((a)[0])))
struct kunit {uint64_t asserts,failures;};
static void consume(const char *fmt,...){(void)fmt;}
#define CHECK(t,a,b,op) do { (t)->asserts++; if(!((uint64_t)(a) op (uint64_t)(b))) (t)->failures++; } while(0)
#define KUNIT_EXPECT_EQ(t,a,b) CHECK(t,a,b,==)
#define KUNIT_EXPECT_GE(t,a,b) CHECK(t,a,b,>=)
#define KUNIT_EXPECT_LE(t,a,b) CHECK(t,a,b,<=)
#define KUNIT_EXPECT_LT(t,a,b) CHECK(t,a,b,<)
#define KUNIT_EXPECT_EQ_MSG(t,a,b,...) do { if(0)consume(__VA_ARGS__); CHECK(t,a,b,==); } while(0)
#define KUNIT_EXPECT_NE_MSG(t,a,b,...) do { if(0)consume(__VA_ARGS__); CHECK(t,a,b,!=); } while(0)
typedef uint64_t(*op)(uint64_t);
static op funcs[5];
static uint64_t calls[5];
static uint64_t call(unsigned i,uint64_t x){assert(i<5);assert(i<3||x!=0);calls[i]++;return funcs[i](x);}
#define ffs(x) ((int)call(0,(uint32_t)(x)))
#define fls(x) ((int)call(1,(uint32_t)(x)))
#define fls64(x) ((int)call(2,(uint64_t)(x)))
#define __ffs(x) ((unsigned long)call(3,(unsigned long)(x)))
#define __fls(x) ((unsigned long)call(4,(unsigned long)(x)))
#define __ffs64(x) ((unsigned long)call(3,(uint64_t)(x)))
#include "ffz.h"
#ifdef ALTERED_EXPECTATION
#include "mutant.inc"
#else
#include "numeric_body.inc"
#endif
int main(int argc,char **argv){
    assert(argc==2);void*lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);
    const char *names[]={"native_linux_ffs32_v1","native_linux_fls32_v1","native_linux_fls64_v1","native_linux_ffs64_nonzero_v1","native_linux_fls64_nonzero_v1"};
    for(unsigned i=0;i<5;i++){funcs[i]=(op)dlsym(lib,names[i]);assert(funcs[i]);}
    struct {const char *name;void(*fn)(struct kunit*);} tests[]={
        {"ffs_basic_correctness_test",ffs_basic_correctness_test},
        {"ffs64_correctness_test",ffs64_correctness_test},
        {"ffs_mathematical_relationships_test",ffs_mathematical_relationships_test},
        {"ffs_edge_cases_test",ffs_edge_cases_test},
        {"ffs64_edge_cases_test",ffs64_edge_cases_test},
        {"ffz_basic_correctness_test",ffz_basic_correctness_test},
        {"ffz_mathematical_relationships_test",ffz_mathematical_relationships_test},
        {"ffz_edge_cases_test",ffz_edge_cases_test},
    };
    uint64_t total=0,bad=0;printf("{\"tests\":{");
    for(unsigned i=0;i<sizeof(tests)/sizeof(tests[0]);i++){
        struct kunit t={0};tests[i].fn(&t);
        printf("%s\"%s\":{\"assertions\":%llu,\"failures\":%llu}",i?",":"",tests[i].name,(unsigned long long)t.asserts,(unsigned long long)t.failures);
        total+=t.asserts;bad+=t.failures;
    }
    printf("},\"assertions\":%llu,\"failures\":%llu,\"calls\":[%llu,%llu,%llu,%llu,%llu]}\n",(unsigned long long)total,(unsigned long long)bad,(unsigned long long)calls[0],(unsigned long long)calls[1],(unsigned long long)calls[2],(unsigned long long)calls[3],(unsigned long long)calls[4]);
    assert(!dlclose(lib));return bad?1:0;
}
