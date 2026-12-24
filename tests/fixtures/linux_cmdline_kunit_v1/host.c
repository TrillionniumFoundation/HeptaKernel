// SPDX-License-Identifier: GPL-2.0-only
/* Original numerical/text assertions on copied literals; never applies any option. */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <stddef.h>
#include <dlfcn.h>
#include <linux/sizes.h>

struct kunit { unsigned assertions; unsigned failures; };
static unsigned count_option, count_range, count_arg, count_mem;
static unsigned random_byte;
static void require(int ok,const char *why){if(!ok){fprintf(stderr,"%s\n",why);exit(3);}}
static void check(struct kunit *t,int ok,int line){t->assertions++;if(!ok){t->failures++;fprintf(stderr,"assertion failed at %d\n",line);}}
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define static_assert _Static_assert
#define KUNIT_EXPECT_EQ_MSG(t,a,b,...) check((t),(uint64_t)(a)==(uint64_t)(b),__LINE__)
#define KUNIT_EXPECT_PTR_EQ_MSG(t,a,b,...) check((t),(a)==(b),__LINE__)
#define KUNIT_EXPECT_PTR_EQ(t,a,b) check((t),(a)==(b),__LINE__)
#define KUNIT_EXPECT_NULL(t,a) check((t),(a)==NULL,__LINE__)
#define KUNIT_ASSERT_NOT_NULL(t,a) do{int ok=(a)!=NULL;check((t),ok,__LINE__);if(!ok)return;}while(0)
#define KUNIT_EXPECT_STREQ(t,a,b) check((t),(a)!=NULL && strcmp((a),(b))==0,__LINE__)
static uint8_t get_random_u8(void){return (uint8_t)random_byte;}
static void *memchr_inv(const void *raw,int c,size_t n){const unsigned char *s=raw;for(size_t i=0;i<n;i++)if(s[i]!=(unsigned char)c)return (void *)(s+i);return NULL;}
static void hex(const void *raw,size_t n){const unsigned char *s=raw;for(size_t i=0;i<n;i++)printf("%02x",s[i]);}
static void *lookup(void *lib,const char *name){void *fn=dlsym(lib,name);require(fn!=NULL,"missing exact library export");return fn;}

#if HOST_NATIVE
static uint64_t (*get_option_fn)(const void*,uint64_t,void*,uint64_t,void*,uint64_t);
static uint64_t (*get_options_fn)(const void*,uint64_t,void*,uint64_t,void*,uint64_t);
static uint64_t (*next_arg_fn)(void*,uint64_t,void*,uint64_t);
static uint64_t (*memparse_fn)(const void*,uint64_t,void*,uint64_t);
#else
static int (*get_option_fn)(char **,int *);
static char *(*get_options_fn)(const char *,int,int *);
static char *(*next_arg_fn)(char *,char **,char **);
static unsigned long long (*memparse_fn)(const char *,char **);
#endif

static int host_get_option(char **p,int *value)
{
	char *start=*p;size_t n=strlen(start)+1;require(n<=64,"unexpected option literal size");
	*value=0x55555555;
#if HOST_NATIVE
	uint8_t ws[8];memset(ws,0x83,sizeof(ws));
	uint64_t result=get_option_fn(start,n,value,4,ws,sizeof(ws));
	require(result<4*n,"invalid option result for original literal");
	int rc=(int)(result&3);*p=start+(result>>2);
#else
	int rc=get_option_fn(p,value);
#endif
	require(*p>=start && *p<start+n && rc>=0 && rc<=3,"option result outside actual literal");
	printf("OPTION %d %td %08x ",rc,*p-start,(unsigned)*value);hex(start,n);printf("\n");count_option++;
	return rc;
}

static char *host_get_options(const char *input,int n,int *out,size_t cap)
{
	size_t size=strlen(input)+1;require(size<=64 && cap>=4 && cap<=64 && cap%4==0 && n>=0 && (size_t)n*4<=cap,"unexpected range literal/output shape");
	if(cap==4 && n==0)out[0]=0;
#if HOST_NATIVE
	uint8_t cfg[72],ws[8];uint64_t v=(uint64_t)n;
	memcpy(cfg,&v,8);memcpy(cfg+8,input,size);memset(ws,0x83,sizeof(ws));
	uint64_t off=get_options_fn(cfg,size+8,out,cap,ws,sizeof(ws));require(off<size,"invalid range return offset");
	char *ret=(char *)input+off;
#else
	char *ret=get_options_fn(input,n,out);
#endif
	require(ret>=input && ret<input+size,"range return outside literal");
	printf("RANGE %d %zu %td ",n,cap,ret-input);hex(input,size);printf(" ");hex(out,cap);printf("\n");count_range++;
	return ret;
}

static char *host_next_arg(char *input,char **param,char **val)
{
	size_t size=strlen(input)+1;require(size<=64,"unexpected text literal size");
	char before[64];memcpy(before,input,size);
#if HOST_NATIVE
	uint64_t offsets[2]={UINT64_MAX,UINT64_MAX};
	uint64_t off=next_arg_fn(input,size,offsets,sizeof(offsets));
	require(off<size && offsets[0]<size && (offsets[1]==UINT64_MAX || offsets[1]<size),"invalid text offsets");
	*param=input+offsets[0];*val=offsets[1]==UINT64_MAX?NULL:input+offsets[1];char *ret=input+off;
#else
	char *ret=next_arg_fn(input,param,val);
#endif
	require(ret>=input && ret<input+size && *param>=input && *param<input+size && (!*val||(*val>=input&&*val<input+size)),"text return outside actual literal");
	printf("ARG %td %td %td ",ret-input,*param-input,*val?*val-input:-1);hex(before,size);printf(" ");hex(input,size);printf("\n");count_arg++;
	return ret;
}

static unsigned long long host_memparse(const char *input,char **end)
{
	size_t size=strlen(input)+1;require(size<=64,"unexpected numeric literal size");
#if HOST_NATIVE
	uint64_t result=UINT64_MAX;uint64_t off=memparse_fn(input,size,&result,8);
	require(off<size,"invalid numeric return offset");*end=(char *)input+off;
#else
	unsigned long long result=memparse_fn(input,end);
#endif
	require(*end>=input && *end<input+size,"numeric return outside actual literal");
	printf("MEM %016llx %td ",(unsigned long long)result,*end-input);hex(input,size);printf("\n");count_mem++;
	return result;
}

#define get_option(p,v) host_get_option((p),(v))
#define get_options(s,n,o) host_get_options((s),(n),(o),__builtin_object_size((o),0))
#define next_arg(s,p,v) host_next_arg((s),(p),(v))
#define memparse(s,e) host_memparse((s),(e))
#include "cmdline_kunit_body.inc"

int main(int argc,char **argv)
{
	require(argc==4,"need exactly three locked ordinary library paths");
	void *v=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL),*r=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL),*t=dlopen(argv[3],RTLD_NOW|RTLD_LOCAL);
	require(v&&r&&t,"locked ordinary library failed to load");
#if HOST_NATIVE
	get_option_fn=lookup(v,"native_linux_get_option_v1");memparse_fn=lookup(v,"native_linux_memparse_v1");get_options_fn=lookup(r,"native_linux_get_options_v1");next_arg_fn=lookup(t,"native_linux_next_arg_v1");
#else
	get_option_fn=lookup(v,"original_get_option");memparse_fn=lookup(v,"original_memparse");get_options_fn=lookup(r,"original_get_options");next_arg_fn=lookup(t,"original_next_arg");
#endif
	struct kunit test={0};
	cmdline_test_noint(&test);
	for(random_byte=0;random_byte<256;random_byte++){cmdline_test_lead_int(&test);cmdline_test_tail_int(&test);}
	cmdline_test_range(&test);cmdline_test_range_overflow(&test);
	cmdline_test_next_arg_quoted_value(&test);cmdline_test_next_arg_bare_quote_regression(&test);cmdline_test_next_arg_mixed_tokens(&test);cmdline_test_memparse(&test);
	printf("SUMMARY %u %u %u %u %u %u\n",count_option,count_range,count_arg,count_mem,test.assertions,test.failures);
	dlclose(t);dlclose(r);dlclose(v);return test.failures?1:0;
}
