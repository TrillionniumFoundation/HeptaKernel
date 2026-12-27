/* Private user-space fixture for original pure numeric test bodies.
 * Not a KUnit implementation or a running kernel test framework. */
#ifndef ORDINARY_KUNIT_FIXTURE_H
#define ORDINARY_KUNIT_FIXTURE_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#define U32_MAX UINT32_MAX
#define U64_MAX UINT64_MAX
#define KUNIT_PARAM_DESC_SIZE 256
#define ARRAY_SIZE(x) (sizeof(x)/sizeof((x)[0]))
#define MODULE_LICENSE(x)
#define MODULE_DESCRIPTION(x)
#define MODULE_AUTHOR(x)
struct fixture_stats {
    unsigned cases, assertions, failures, descriptions;
    uint64_t digest;
};
extern struct fixture_stats ordinary_stats;
struct kunit {const void *param_value;};
struct fixture_params {const void *base;size_t count,size;void (*describe)(const void*,char*);};
struct kunit_case {void (*run)(struct kunit*);const struct fixture_params *params;};
struct kunit_suite {const char*name;struct kunit_case *test_cases;};
static inline long strscpy(char *d,const char *s,size_t n){
    if(!n)return -1;
    size_t i=0;while(i+1<n&&s[i]){d[i]=s[i];i++;}d[i]=0;
    return s[i]?-1:(long)i;
}
static inline void fixture_expect(uint64_t a,uint64_t b,bool same){
    ordinary_stats.assertions++;
    ordinary_stats.digest=(ordinary_stats.digest^a)*UINT64_C(1099511628211);
    ordinary_stats.digest=(ordinary_stats.digest^b)*UINT64_C(1099511628211);
    if(!same)ordinary_stats.failures++;
}
#define KUNIT_EXPECT_EQ(test,a,b) do{(void)(test);__auto_type xa=(a);__auto_type xb=(b);fixture_expect((uint64_t)xa,(uint64_t)xb,xa==xb);}while(0)
#define KUNIT_ARRAY_PARAM(name,array,descfn) \
 static void name##_describe(const void *p,char *d){descfn((const __typeof__((array)[0])*)p,d);} \
 static const struct fixture_params name##_gen_params={(array),ARRAY_SIZE(array),sizeof((array)[0]),name##_describe}
#define KUNIT_CASE_PARAM(fn,gen) { .run=(fn), .params=&(gen) }
static inline void fixture_suite(const struct kunit_suite *s){
    for(const struct kunit_case *c=s->test_cases;c->run;c++){
        for(size_t i=0;i<c->params->count;i++){
            struct kunit test={(const unsigned char*)c->params->base+i*c->params->size};
            char desc[KUNIT_PARAM_DESC_SIZE];desc[0]=0;c->params->describe(test.param_value,desc);
            if(!desc[0])ordinary_stats.failures++;
            ordinary_stats.descriptions++;ordinary_stats.cases++;
            c->run(&test);
        }
    }
}
#define kunit_test_suite(suite) void KUNIT_ENTRY(void){fixture_suite(&(suite));}
#define kunit_test_suites(suite) void KUNIT_ENTRY(void){fixture_suite((suite));}
#endif
#define KUNIT_ARRAY_PARAM_DESC(name,array,field) \
 static void name##_describe(const void *p,char *d){const __typeof__((array)[0])*v=p;strscpy(d,v->field,KUNIT_PARAM_DESC_SIZE);} \
 static const struct fixture_params name##_gen_params={(array),ARRAY_SIZE(array),sizeof((array)[0]),name##_describe}
