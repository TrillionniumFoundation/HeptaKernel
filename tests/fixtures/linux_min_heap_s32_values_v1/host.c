// SPDX-License-Identifier: GPL-2.0-only
/* Min/max binary priority ordering on supplied local integer arrays, not an allocator. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <linux/min_heap.h>

struct kunit { const void *param_value; unsigned assertions; unsigned failures; };
static unsigned counts[5];static uint32_t random_word;
static bool less_than(const void *,const void *,void *);
static bool greater_than(const void *,const void *,void *);
static void require(int ok,const char *msg){if(!ok){fprintf(stderr,"%s\n",msg);exit(3);}}
static void check(struct kunit *t,int ok,int line){t->assertions++;if(!ok){t->failures++;fprintf(stderr,"assertion failed at %d\n",line);}}
#define KUNIT_ARRAY_PARAM_DESC(...)
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define KUNIT_EXPECT_LE(t,a,b) check((t),(a)<=(b),__LINE__)
#define KUNIT_EXPECT_GE(t,a,b) check((t),(a)>=(b),__LINE__)
static uint32_t get_random_u32(void){random_word=random_word*1664525u+1013904223u;return random_word;}
static unsigned mode_of(const struct min_heap_callbacks *f,void *args)
{
	require(f->swp==NULL&&args==NULL&&(f->less==less_than||f->less==greater_than),"unexpected original numeric comparator");
	return f->less==greater_than;
}
static void emit(unsigned op,min_heap_char *h,size_t before,unsigned mode,uint64_t arg,bool result)
{
	require(h->nr<=h->size&&h->size==13,"unexpected original array shape");
	printf("OP %u %zu %zu %u %llu %u ",op,before,h->nr,mode,(unsigned long long)arg,result);
	for(size_t i=0;i<h->size*4;i++)printf("%02x",(unsigned char)h->data[i]);
	printf("\n");counts[op]++;
}

#if HOST_NATIVE
extern uint64_t native_linux_min_heap_s32_heapify_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_min_heap_s32_pop_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_min_heap_s32_push_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_min_heap_s32_pop_push_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_min_heap_s32_del_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
static bool update(min_heap_char*h,uint64_t result)
{
	if(result==UINT64_C(0x8000000000000000))return false;
	require(result<=h->size,"unexpected native count");h->nr=result;return true;
}
#endif
static void host_heapify(min_heap_char*h,const struct min_heap_callbacks*f,void*args)
{
	size_t old=h->nr;unsigned mode=mode_of(f,args);
#if HOST_NATIVE
	require(update(h,native_linux_min_heap_s32_heapify_values_v1(h->data,h->size*4,h->nr,h->size,mode)),"heapify rejected original full literal");
#else
	__min_heapify_all_inline(h,4,f,args);
#endif
	emit(0,h,old,mode,0,true);
}
static bool host_pop(min_heap_char*h,const struct min_heap_callbacks*f,void*args)
{
	size_t old=h->nr;unsigned mode=mode_of(f,args);
#if HOST_NATIVE
	bool rc=update(h,native_linux_min_heap_s32_pop_values_v1(h->data,h->size*4,h->nr,h->size,mode));
#else
	bool rc=__min_heap_pop_inline(h,4,f,args);
#endif
	emit(1,h,old,mode,0,rc);return rc;
}
static bool host_push(min_heap_char*h,const void *value,const struct min_heap_callbacks*f,void*args)
{
	size_t old=h->nr;unsigned mode=mode_of(f,args);uint32_t raw;memcpy(&raw,value,4);
	if(h->nr==0)memset(h->data,0x91,h->size*4); /* only unoccupied caller storage */
#if HOST_NATIVE
	bool rc=update(h,native_linux_min_heap_s32_push_values_v1(h->data,h->size*4,h->nr,h->size,mode,raw));
#else
	bool rc=__min_heap_push_inline(h,value,4,f,args);
#endif
	emit(2,h,old,mode,raw,rc);return rc;
}
static void host_pop_push(min_heap_char*h,const void *value,const struct min_heap_callbacks*f,void*args)
{
	size_t old=h->nr;unsigned mode=mode_of(f,args);uint32_t raw;memcpy(&raw,value,4);
#if HOST_NATIVE
	require(update(h,native_linux_min_heap_s32_pop_push_values_v1(h->data,h->size*4,h->nr,h->size,mode,raw)),"pop_push refused original literal");
#else
	__min_heap_pop_push_inline(h,value,4,f,args);
#endif
	emit(3,h,old,mode,raw,true);
}
static bool host_del(min_heap_char*h,size_t idx,const struct min_heap_callbacks*f,void*args)
{
	size_t old=h->nr;unsigned mode=mode_of(f,args);
#if HOST_NATIVE
	bool rc=update(h,native_linux_min_heap_s32_del_values_v1(h->data,h->size*4,h->nr,h->size,mode,idx));
#else
	bool rc=__min_heap_del_inline(h,4,idx,f,args);
#endif
	emit(4,h,old,mode,idx,rc);return rc;
}

#undef min_heapify_all_inline
#undef min_heap_pop_inline
#undef min_heap_push_inline
#undef min_heap_pop_push_inline
#undef min_heap_del_inline
#define min_heapify_all_inline(h,f,a) host_heapify((min_heap_char*)(h),(f),(a))
#define min_heap_pop_inline(h,f,a) host_pop((min_heap_char*)(h),(f),(a))
#define min_heap_push_inline(h,v,f,a) host_push((min_heap_char*)(h),(v),(f),(a))
#define min_heap_pop_push_inline(h,v,f,a) host_pop_push((min_heap_char*)(h),(v),(f),(a))
#define min_heap_del_inline(h,i,f,a) host_del((min_heap_char*)(h),(i),(f),(a))
#include "min_heap_kunit_body.inc"

int main(void)
{
	struct kunit test={0};
	for(unsigned seed=0;seed<8;seed++)for(unsigned mode=0;mode<2;mode++){
		random_word=0x8aa16b35u+seed;test.param_value=&min_heap_cases[mode];
		test_heapify_all(&test);test_heap_push(&test);test_heap_pop_push(&test);test_heap_del(&test);
	}
	printf("SUMMARY %u %u %u %u %u %u %u\n",counts[0],counts[1],counts[2],counts[3],counts[4],test.assertions,test.failures);
	return test.failures?1:0;
}
