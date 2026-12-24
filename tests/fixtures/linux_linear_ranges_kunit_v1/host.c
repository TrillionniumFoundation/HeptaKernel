// SPDX-License-Identifier: GPL-2.0-only
/* Ordinary copied numeric ranges, no registers, driver, device, or voltage action. */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <linux/errno.h>
#include <linux/linear_range.h>

struct kunit { unsigned assertions; unsigned failures; };
static unsigned calls,native_get_calls,native_low_calls,native_high_calls,native_count_calls;
static void require(int ok,const char *why){if(!ok){fprintf(stderr,"%s\n",why);exit(3);}}
static void check(struct kunit *t,int ok,int line){t->assertions++;if(!ok){t->failures++;fprintf(stderr,"assertion failed at %d\n",line);}}
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define KUNIT_EXPECT_EQ(t,a,b) check((t),(long long)(a)==(long long)(b),__LINE__)
#define KUNIT_EXPECT_NE(t,a,b) check((t),(long long)(a)!=(long long)(b),__LINE__)
#define KUNIT_EXPECT_LE(t,a,b) check((t),(long long)(a)<=(long long)(b),__LINE__)
#define KUNIT_EXPECT_TRUE(t,a) check((t),(a),__LINE__)
#define KUNIT_EXPECT_FALSE(t,a) check((t),!(a),__LINE__)

#if HOST_NATIVE
extern uint64_t native_linux_linear_range_get_v1(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
extern uint64_t native_linux_linear_range_low_v1(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
extern uint64_t native_linux_linear_range_high_v1(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
extern uint64_t native_linux_linear_range_count_array2_value_v1(uint32_t,uint32_t,uint32_t,uint32_t,uint64_t);
static int unpack(uint64_t result,unsigned int *out,bool *found)
{
	require((result >> 34)==0,"unexpected packed result");
	if(found)*found=(result&(UINT64_C(1)<<33))!=0;
	if(!(result&(UINT64_C(1)<<32))){require(result==0,"nonzero error payload");return -EINVAL;}
	*out=(unsigned int)result;
	return 0;
}
static int scalar_get(const struct linear_range *r,unsigned int sel,unsigned int *val)
{
	native_get_calls++;
	return unpack(native_linux_linear_range_get_v1(r->min,r->min_sel,r->max_sel,r->step,sel),val,NULL);
}
static int scalar_low(const struct linear_range *r,unsigned int val,unsigned int *sel,bool *found)
{
	native_low_calls++;
	return unpack(native_linux_linear_range_low_v1(r->min,r->min_sel,r->max_sel,r->step,val),sel,found);
}
/* These two literal-array traversal bodies are exact extracts of the original C. */
#define linear_range_get_value_array composed_get_array
#define linear_range_get_value scalar_get
#define linear_range_get_selector_low_array composed_low_array
#define linear_range_get_selector_low scalar_low
#include "linear_array_body.inc"
#undef linear_range_get_value_array
#undef linear_range_get_value
#undef linear_range_get_selector_low_array
#undef linear_range_get_selector_low
#endif

static int host_get_array(const struct linear_range *r,int n,unsigned int sel,unsigned int *val)
{
	require(n==2,"unexpected literal range count");*val=0x91919191;
#if HOST_NATIVE
	int rc=composed_get_array(r,n,sel,val);
#else
	int rc=linear_range_get_value_array(r,n,sel,val);
#endif
	printf("GET %u %d %08x\n",sel,rc,*val);calls++;return rc;
}
static int host_low_array(const struct linear_range *r,int n,unsigned int value,unsigned int *sel,bool *found)
{
	require(n==2,"unexpected literal range count");*sel=0x91919191;*found=true;
#if HOST_NATIVE
	int rc=composed_low_array(r,n,value,sel,found);
#else
	int rc=linear_range_get_selector_low_array(r,n,value,sel,found);
#endif
	printf("LOW %u %d %08x %u\n",value,rc,*sel,*found);calls++;return rc;
}
static int host_high(const struct linear_range *r,unsigned int value,unsigned int *sel,bool *found)
{
	*sel=0x91919191;*found=true;
#if HOST_NATIVE
	native_high_calls++;
	int rc=unpack(native_linux_linear_range_high_v1(r->min,r->min_sel,r->max_sel,r->step,value),sel,found);
#else
	int rc=linear_range_get_selector_high(r,value,sel,found);
#endif
	printf("HIGH %u %d %08x %u\n",value,rc,*sel,*found);calls++;return rc;
}
static unsigned int host_count(const struct linear_range *r,int n)
{
	require(n==2,"unexpected literal range count");
#if HOST_NATIVE
	native_count_calls++;
	uint64_t rc=native_linux_linear_range_count_array2_value_v1(r[0].min_sel,r[0].max_sel,r[1].min_sel,r[1].max_sel,(uint64_t)n);
	require(rc<=UINT32_MAX,"invalid array count for original literal");
#else
	unsigned int rc=linear_range_values_in_range_array(r,n);
#endif
	printf("COUNT %u\n",(unsigned int)rc);calls++;return (unsigned int)rc;
}

#define linear_range_get_value_array host_get_array
#define linear_range_get_selector_low_array host_low_array
#define linear_range_get_selector_high host_high
#define linear_range_values_in_range_array host_count
#include "linear_kunit_body.inc"

int main(void)
{
	struct kunit test={0};
	range_test_get_value_amount(&test);range_test_get_selector_high(&test);range_test_get_selector_low(&test);range_test_get_value(&test);
	printf("SUMMARY %u %u %u\n",calls,test.assertions,test.failures);
#if HOST_NATIVE
	fprintf(stderr,"NATIVE_CALLS %u %u %u %u\n",native_get_calls,native_low_calls,native_high_calls,native_count_calls);
#endif
	return test.failures?1:0;
}
