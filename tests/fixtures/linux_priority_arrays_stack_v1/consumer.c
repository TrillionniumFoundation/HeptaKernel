// SPDX-License-Identifier: GPL-2.0-only
/* Exact ordinary user-space stack probe for six numerical-array ABI entries. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>

#define N 8192
#define STACK_BYTES 16384
#define RESERVE 4096
extern uint64_t native_linux_sort_s32_values_v1(void *,uint64_t,uint64_t);
extern uint64_t native_linux_min_heap_s32_heapify_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_min_heap_s32_pop_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_min_heap_s32_push_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_min_heap_s32_pop_push_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_min_heap_s32_del_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
struct guarded_array { uint32_t left; int32_t data[N]; uint32_t right; };
static struct guarded_array sort_array,priority[2];
static int32_t sorted[N],sorted_small[999];
static int32_t initial[N];
static unsigned calls;
static unsigned char *stack_base;

static int cmp(const void*a,const void*b){int32_t x=*(const int32_t*)a,y=*(const int32_t*)b;return(x>y)-(x<y);}
static bool heap_property(const int32_t*a,size_t n,unsigned mode)
{
	for(size_t i=1;i<n;i++)if(mode?a[(i-1)/2]<a[i]:a[(i-1)/2]>a[i])return false;
	return true;
}
static bool canary(const struct guarded_array*a){return a->left==0x12345678u&&a->right==0x87654321u;}
static void *worker(void *unused)
{
	(void)unused;
	volatile unsigned char reserve[RESERVE];
	for(size_t i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i%251);
	if((uintptr_t)&reserve[0]<(uintptr_t)stack_base || (uintptr_t)&reserve[RESERVE]>(uintptr_t)stack_base+STACK_BYTES)return (void*)1;
	if(native_linux_sort_s32_values_v1(sort_array.data,sizeof(sort_array.data),N)!=0)return (void*)2;
	calls++;if(!canary(&sort_array)||memcmp(sort_array.data,sorted,sizeof(sorted)))return (void*)3;
	memcpy(sort_array.data,initial,sizeof(sort_array.data));int32_t tail=sort_array.data[999];
	if(native_linux_sort_s32_values_v1(sort_array.data,999*4,999)!=0)return (void*)4;
	calls++;if(!canary(&sort_array)||memcmp(sort_array.data,sorted_small,sizeof(sorted_small))||sort_array.data[999]!=tail)return (void*)5;
	for(unsigned mode=0;mode<2;mode++){
		struct guarded_array *a=&priority[mode];uint64_t n=N;
		if(native_linux_min_heap_s32_heapify_values_v1(a->data,sizeof(a->data),n,N,mode)!=n)return (void*)6;
		calls++;if(!heap_property(a->data,n,mode)||a->data[0]!=sorted[mode?N-1:0])return (void*)7;
		uint64_t next=native_linux_min_heap_s32_pop_values_v1(a->data,sizeof(a->data),n,N,mode);
		calls++;if(next!=n-1||!heap_property(a->data,next,mode))return (void*)8;n=next;
		uint32_t extreme=mode?0x7fffffffu:0x80000000u;
		next=native_linux_min_heap_s32_push_values_v1(a->data,sizeof(a->data),n,N,mode,extreme);
		calls++;if(next!=N||!heap_property(a->data,next,mode)||(uint32_t)a->data[0]!=extreme)return (void*)9;n=next;
		next=native_linux_min_heap_s32_pop_push_values_v1(a->data,sizeof(a->data),n,N,mode,mode?0x80000000u:0x7fffffffu);
		calls++;if(next!=n||!heap_property(a->data,next,mode))return (void*)10;n=next;
		next=native_linux_min_heap_s32_del_values_v1(a->data,sizeof(a->data),n,N,mode,4096);
		calls++;if(next!=n-1||!heap_property(a->data,next,mode)||!canary(a))return (void*)11;
	}
	for(size_t i=0;i<RESERVE;i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)12;
	return NULL;
}
static bool guard_fault(unsigned char *p)
{
	pid_t child=fork();if(child<0)return false;
	if(child==0){*(volatile unsigned char*)p=1;_exit(0);}
	int status;if(waitpid(child,&status,0)!=child)return false;
	return WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV;
}
int main(void)
{
	struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;
	uint32_t seed=0x1234abcd;for(size_t i=0;i<N;i++){seed=seed*1664525u+1013904223u;initial[i]=(int32_t)seed;}
	for(size_t i=0;i<2;i++){priority[i].left=0x12345678u;priority[i].right=0x87654321u;memcpy(priority[i].data,initial,sizeof(initial));}
	sort_array.left=0x12345678u;sort_array.right=0x87654321u;memcpy(sort_array.data,initial,sizeof(initial));
	memcpy(sorted,initial,sizeof(sorted));memcpy(sorted_small,initial,sizeof(sorted_small));qsort(sorted,N,sizeof(int32_t),cmp);qsort(sorted_small,999,sizeof(int32_t),cmp);
	long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
	unsigned char *region=mmap(NULL,STACK_BYTES+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
	if(region==MAP_FAILED)return 4;stack_base=region+page;
	if(mprotect(stack_base,STACK_BYTES,PROT_READ|PROT_WRITE))return 5;
	pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,STACK_BYTES))return 6;
	void *address;size_t actual_n;if(pthread_attr_getstack(&attr,&address,&actual_n)||address!=stack_base||actual_n!=STACK_BYTES)return 7;
	pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 8;
	pthread_attr_destroy(&attr);if(rc){fprintf(stderr,"ordinary worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
	if(calls!=12||!guard_fault(region)||!guard_fault(region+page+STACK_BYTES))return 10;
	if(munmap(region,STACK_BYTES+2*page))return 11;
	printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":12,\"guard_faults\":2,\"array_max_count\":8192}\n");
	return 0;
}
