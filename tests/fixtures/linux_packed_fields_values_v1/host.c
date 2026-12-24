// SPDX-License-Identifier: GPL-2.0-only
/* Original literal field fixtures over local byte arrays; no external register or packet. */
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;typedef uint16_t u16;typedef uint32_t u32;typedef uint64_t u64;
#define __packed __attribute__((packed))
#define sizeof_field(type,member) sizeof(((type *)0)->member)
#include "fields_compat.inc"
struct kunit{unsigned assertions;unsigned failures;};
static unsigned packs,unpacks;
static void require(int ok,const char*why){if(!ok){fprintf(stderr,"%s\n",why);exit(3);}}
static void check(struct kunit*t,int ok,int line){t->assertions++;if(!ok){t->failures++;fprintf(stderr,"assertion failed at %d\n",line);}}
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define KUNIT_EXPECT_EQ(t,a,b) check((t),(u64)(a)==(u64)(b),__LINE__)
#define KUNIT_EXPECT_MEMEQ(t,a,b,n) check((t),memcmp((a),(b),(n))==0,__LINE__)
static void hex(const void *p,size_t n){for(size_t i=0;i<n;i++)printf("%02x",((const unsigned char*)p)[i]);}
#if HOST_NATIVE
extern u64 native_linux_pack_fields_values_v1(void *,u64,const void *,u64,const void *,u64);
extern u64 native_linux_unpack_fields_values_v1(const void *,u64,void *,u64,const void *,u64);
static void descriptors(u8 *out,const struct packed_field_u8 *f,size_t n,u8 quirks)
{
	u64 header=(u64)n|((u64)quirks<<16);memcpy(out,&header,8);
	for(size_t i=0;i<n;i++){u64 r=(u64)f[i].startbit|((u64)f[i].endbit<<16)|((u64)f[i].offset<<32)|((u64)f[i].size<<48);memcpy(out+8+i*8,&r,8);}
}
#else
extern void original_pack_fields_u8(void*,size_t,const void*,const struct packed_field_u8*,size_t,u8);
extern void original_unpack_fields_u8(const void*,size_t,void*,const struct packed_field_u8*,size_t,u8);
#endif
static void host_pack_fields(void *p,size_t pn,const void *v,size_t vn,const struct packed_field_u8 *f,size_t n,u8 q)
{
	require(pn==8&&vn<=32&&n==6&&q==0,"unexpected literal original field shape");
#if HOST_NATIVE
	u8 d[56];descriptors(d,f,n,q);require(native_linux_pack_fields_values_v1(p,pn,v,vn,d,sizeof(d))==0,"native field pack refused original literal");
#else
	original_pack_fields_u8(p,pn,v,f,n,q);
#endif
	printf("PACK %zu %zu ",pn,vn);hex(p,pn);printf("\n");packs++;
}
static void host_unpack_fields(const void *p,size_t pn,void *v,size_t vn,const struct packed_field_u8*f,size_t n,u8 q)
{
	require(pn==8&&vn<=32&&n==6&&q==0,"unexpected literal original field shape");
	/* Original field members start at zero; initialize unused host padding for an exact transcript. */
	memset(v,0,vn);
#if HOST_NATIVE
	u8 d[56];descriptors(d,f,n,q);require(native_linux_unpack_fields_values_v1(p,pn,v,vn,d,sizeof(d))==0,"native field unpack refused original literal");
#else
	original_unpack_fields_u8(p,pn,v,f,n,q);
#endif
	printf("UNPACK %zu %zu ",pn,vn);hex(v,vn);printf("\n");unpacks++;
}
#define pack_fields(p,n,u,f,q) host_pack_fields((p),(n),(u),sizeof(*(u)),(f),ARRAY_SIZE(f),(q))
#define unpack_fields(p,n,u,f,q) host_unpack_fields((p),(n),(u),sizeof(*(u)),(f),ARRAY_SIZE(f),(q))
#include "packing_fields_kunit_body.inc"
int main(void){struct kunit test={0};packing_test_pack_fields(&test);packing_test_unpack_fields(&test);printf("SUMMARY %u %u %u %u\n",packs,unpacks,test.assertions,test.failures);return test.failures?1:0;}
