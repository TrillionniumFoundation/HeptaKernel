/* SPDX-License-Identifier: GPL-2.0+ */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <dlfcn.h>
#include <assert.h>
#include <limits.h>
typedef uint32_t u32;
_Static_assert(sizeof(long)*CHAR_BIT==64,"LP64");
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
struct kunit {uint64_t assertions,failures;};
#define KUNIT_ASSERT_EQ(t,a,b) do{(t)->assertions++;if((long)(a)!=(long)(b)){(t)->failures++;return;}}while(0)
#ifdef ORIGINAL
#include "ascending.inc"
#include "descending.inc"
#else
typedef uint64_t (*fn1)(int64_t,int64_t);
typedef uint64_t (*fn2)(int64_t,int64_t,int64_t);
typedef uint64_t (*fn4)(int64_t,int64_t,int64_t,int64_t,int64_t);
static fn1 ones[2];static fn2 pairs[2];static fn4 quads[2];
static uint64_t calls[2][3],routes[2][3],merge_ties[2];
static unsigned copied(unsigned desc,int64_t x,const int64_t *v,unsigned n){
    assert(desc<2&&(n==4||n==5||n==8)&&x>=-4096&&x<=4096);
    for(unsigned i=0;i<n;i++){assert(v[i]>=-4096&&v[i]<=4096);if(i)assert(desc?v[i-1]>v[i]:v[i-1]<v[i]);}
    unsigned bucket=n==4?0:n==5?1:2;routes[desc][bucket]++;calls[desc][2]++;
    uint64_t a=quads[desc](x,v[0],v[1],v[2],v[3]);assert(a<4);
    if(n==4)return (unsigned)a;
    uint64_t b;
    if(n==5){calls[desc][0]++;b=ones[desc](x,v[4]);assert(b==0);}
    else{calls[desc][2]++;b=quads[desc](x,v[4],v[5],v[6],v[7]);assert(b<4);}
    b+=4;calls[desc][1]++;uint64_t w=pairs[desc](x,v[a],v[b]);assert(w<2);
    int64_t da=x-v[a],db=x-v[b];if(da<0)da=-da;if(db<0)db=-db;
    if(da==db){merge_ties[desc]++;
#ifdef WRONG_MERGE_TIE
        w^=1;
#endif
    }
    return (unsigned)(w?b:a);
}
/* Only these literal fixture arrays are copied to ordinary scalar arguments. */
#define COPIED(x,a,as,d) ({ unsigned n=(as); int64_t vals[8]; assert(n<=8); for(unsigned q=0;q<n;q++)vals[q]=(a)[q]; copied(d,(x),vals,n); })
#define find_closest(x,a,as) COPIED(x,a,as,0)
#define find_closest_descending(x,a,as) COPIED(x,a,as,1)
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
    assert(argc==2);void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);
    const char *order[]={"asc","desc"};char name[96];
    for(unsigned d=0;d<2;d++){
        snprintf(name,sizeof(name),"native_linux_closest_%s1_value_v1",order[d]);ones[d]=(fn1)dlsym(lib,name);
        snprintf(name,sizeof(name),"native_linux_closest_%s2_value_v1",order[d]);pairs[d]=(fn2)dlsym(lib,name);
        snprintf(name,sizeof(name),"native_linux_closest_%s4_value_v1",order[d]);quads[d]=(fn4)dlsym(lib,name);assert(ones[d]&&pairs[d]&&quads[d]);
    }
#endif
    struct kunit a={0},d={0};test_find_closest(&a);test_find_closest_descending(&d);
    printf("{\"asc\":{\"assertions\":%llu,\"failures\":%llu},\"desc\":{\"assertions\":%llu,\"failures\":%llu}",(unsigned long long)a.assertions,(unsigned long long)a.failures,(unsigned long long)d.assertions,(unsigned long long)d.failures);
#ifndef ORIGINAL
    printf(",\"native_calls\":[[%llu,%llu,%llu],[%llu,%llu,%llu]],\"route_counts\":[[%llu,%llu,%llu],[%llu,%llu,%llu]],\"merge_ties\":[%llu,%llu]",(unsigned long long)calls[0][0],(unsigned long long)calls[0][1],(unsigned long long)calls[0][2],(unsigned long long)calls[1][0],(unsigned long long)calls[1][1],(unsigned long long)calls[1][2],(unsigned long long)routes[0][0],(unsigned long long)routes[0][1],(unsigned long long)routes[0][2],(unsigned long long)routes[1][0],(unsigned long long)routes[1][1],(unsigned long long)routes[1][2],(unsigned long long)merge_ties[0],(unsigned long long)merge_ties[1]);assert(!dlclose(lib));
#endif
    printf("}\n");return a.failures||d.failures?1:0;
}
