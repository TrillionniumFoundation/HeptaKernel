// SPDX-License-Identifier: GPL-2.0-only
/* Original sort test body on a fixed user-space array, not an actual kernel allocation. */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/sort.h>

struct kunit { unsigned assertions; unsigned failures; };
static int own_array[1002];
static unsigned sort_calls;
static int cmpint(const void *,const void *);
static void require(int ok,const char *msg){if(!ok){fprintf(stderr,"%s\n",msg);exit(3);}}
static void check(struct kunit *t,int ok,int line){t->assertions++;if(!ok){t->failures++;fprintf(stderr,"assertion failed at %d\n",line);}}
#define KUNIT_ASSERT_NOT_ERR_OR_NULL(t,p) do{int ok=(p)!=NULL;check(t,ok,__LINE__);if(!ok)return;}while(0)
#define KUNIT_ASSERT_LE(t,a,b) do{int ok=(a)<=(b);check(t,ok,__LINE__);if(!ok)return;}while(0)
#define GFP_KERNEL 0
static void *kunit_kmalloc_array(struct kunit *test,size_t n,size_t s,int flags)
{
	(void)test;(void)flags;require(n==1000&&s==4&&sizeof(int)==4,"unexpected original fixed int array");
	for(size_t i=0;i<1002;i++)own_array[i]=0x55555555;
	return own_array+1;
}
static void hex(const void *raw,size_t n){const unsigned char *s=raw;for(size_t i=0;i<n;i++)printf("%02x",s[i]);}
#if HOST_NATIVE
extern uint64_t native_linux_sort_s32_values_v1(void *,uint64_t,uint64_t);
#endif
static void host_sort(void *base,size_t n,size_t size,cmp_func_t cmp,swap_func_t swap)
{
	require(base==own_array+1 && (n==1000||n==999) && size==4 && cmp==cmpint && swap==NULL,"unexpected original sort shape or comparator");
	int *a=base;int tail=a[999];
	for(size_t i=0;i<n;i++)require(a[i]>=-6598&&a[i]<=6598,"original subtraction comparator domain differs");
	printf("BEFORE %zu ",n);hex(a,4000);printf("\n");
#if HOST_NATIVE
	require(native_linux_sort_s32_values_v1(a,n*4,n)==0,"native signed32 sort refused original shape");
#else
	sort(a,n,size,cmp,swap);
#endif
	require(own_array[0]==0x55555555&&own_array[1001]==0x55555555,"ordinary caller canary changed");
	if(n==999)require(a[999]==tail,"999-item original suffix changed");
	printf("AFTER %zu ",n);hex(a,4000);printf("\n");sort_calls++;
}

#define sort(a,n,s,c,w) host_sort((a),(n),(s),(c),(w))
#include "sort_kunit_body.inc"

int main(void)
{
	struct kunit test={0};test_sort(&test);
	printf("SUMMARY %u %u %u\n",sort_calls,test.assertions,test.failures);
	return test.failures?1:0;
}
