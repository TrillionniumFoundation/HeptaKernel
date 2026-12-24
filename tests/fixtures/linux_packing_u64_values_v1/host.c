// SPDX-License-Identifier: GPL-2.0-only
/* Original pack/unpack literal bodies, copied bytes only; no real device or packet data. */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;typedef uint64_t u64;
#include "packing_flags.inc"
struct kunit {const void *param_value;unsigned assertions;unsigned failures;};
static unsigned pack_calls,unpack_calls;
static unsigned char own[80];
static void require(int ok,const char *why){if(!ok){fprintf(stderr,"%s\n",why);exit(3);}}
static void check(struct kunit*t,int ok,int line){t->assertions++;if(!ok){t->failures++;fprintf(stderr,"assertion failed at %d\n",line);}}
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define KUNIT_ARRAY_PARAM_DESC(...)
#define KUNIT_ASSERT_NOT_NULL(t,p) do{int ok=(p)!=NULL;check(t,ok,__LINE__);if(!ok)return;}while(0)
#define KUNIT_EXPECT_EQ_MSG(t,a,b,...) check((t),(u64)(a)==(u64)(b),__LINE__)
#define KUNIT_EXPECT_EQ(t,a,b) check((t),(u64)(a)==(u64)(b),__LINE__)
#define KUNIT_EXPECT_MEMEQ(t,a,b,n) check((t),memcmp((a),(b),(n))==0,__LINE__)
#define GFP_KERNEL 0
static void *kunit_kzalloc(struct kunit*t,size_t len,int flags){(void)t;(void)flags;require(len<=64,"original literal exceeds host array");memset(own,0x91,sizeof(own));memset(own+8,0,len);return own+8;}
static void hex(const void*p,size_t len){const unsigned char *x=p;for(size_t i=0;i<len;i++)printf("%02x",x[i]);}
#if HOST_NATIVE
extern u64 native_linux_pack_u64_values_v1(void*,u64,u64,u64,u64,u64);
extern u64 native_linux_unpack_u64_values_v1(const void*,u64,void*,u64,u64,u64);
static int status(u64 s){if(s==0)return 0;if(s==UINT64_C(18446744073709551594))return -22;if(s==UINT64_C(18446744073709551582))return -34;require(0,"unexpected native refusal on original literal");return -1;}
#else
extern int original_pack(void*,u64,size_t,size_t,size_t,u8);
extern int original_unpack(const void*,u64*,size_t,size_t,size_t,u8);
#endif
static int host_pack(void *buf,u64 value,size_t start,size_t end,size_t len,u8 quirks)
{
	require(buf==own+8&&len<=64,"invalid original copied pack shape");
#if HOST_NATIVE
	int rc=status(native_linux_pack_u64_values_v1(buf,len,value,start,end,quirks));
#else
	int rc=original_pack(buf,value,start,end,len,quirks);
#endif
	for(size_t i=0;i<8;i++)require(own[i]==0x91,"prefix modified");for(size_t i=8+len;i<sizeof(own);i++)require(own[i]==0x91,"suffix modified");
	printf("PACK %zu %zu %zu %u %016llx %d ",len,start,end,quirks,(unsigned long long)value,rc);hex(buf,len);printf("\n");pack_calls++;return rc;
}
static int host_unpack(const void *buf,u64 *value,size_t start,size_t end,size_t len,u8 quirks)
{
	require(len<=64&&start<=UINT32_MAX&&end<=UINT32_MAX,"invalid original copied unpack shape");*value=UINT64_C(0x9191919191919191);
#if HOST_NATIVE
	int rc=status(native_linux_unpack_u64_values_v1(buf,len,value,8,((u64)start<<32)|end,quirks));
#else
	int rc=original_unpack(buf,value,start,end,len,quirks);
#endif
	printf("UNPACK %zu %zu %zu %u %016llx %d ",len,start,end,quirks,(unsigned long long)*value,rc);hex(buf,len);printf("\n");unpack_calls++;return rc;
}
#define pack host_pack
#define unpack host_unpack
#include "packing_kunit_body.inc"
int main(void){struct kunit test={0};for(size_t i=0;i<ARRAY_SIZE(cases);i++){test.param_value=&cases[i];packing_test_pack(&test);packing_test_unpack(&test);}printf("SUMMARY %u %u %u %u\n",pack_calls,unpack_calls,test.assertions,test.failures);return test.failures?1:0;}
