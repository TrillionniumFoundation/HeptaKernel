// SPDX-License-Identifier: GPL-2.0-only
/* Standalone anonymous integer numerical provider guard only. */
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
#if GROUP==0
extern uint64_t native_linux_sched_supplied_word_zero_masks_v1(uint64_t,uint64_t,void*,size_t);
#define INVOKE(x,m,p,n) native_linux_sched_supplied_word_zero_masks_v1(x,m,p,n)
#define WIDTH 40
#elif GROUP==1
extern uint64_t native_linux_sched_supplied_zero_bytemask_v1(uint64_t,uint64_t,void*,size_t);
#define INVOKE(x,m,p,n) native_linux_sched_supplied_zero_bytemask_v1(x,m,p,n)
#define WIDTH 8
#elif GROUP==2
extern uint64_t native_linux_sched_supplied_word_mask_projection64_v1(uint64_t,void*,size_t);
#define INVOKE(x,m,p,n) native_linux_sched_supplied_word_mask_projection64_v1(x,p,n)
#define WIDTH 24
#else
extern uint64_t native_linux_sched_supplied_word_byte_count_mask_v1(uint64_t,uint64_t,void*,size_t);
#define INVOKE(x,m,p,n) native_linux_sched_supplied_word_byte_count_mask_v1(x,m,p,n)
#define WIDTH 8
#endif
struct row{uint64_t x,m,n,rc,v[5];};
#include "rows.h"
static unsigned char *stack_base,out[56];static unsigned calls;
static uint64_t decode(const unsigned char *p){uint64_t x=0;for(unsigned i=0;i<8;i++)x|=(uint64_t)p[i]<<(8*i);return x;}
static bool all(const unsigned char *p,size_t n,unsigned char b){for(size_t i=0;i<n;i++)if(p[i]!=b)return false;return true;}
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
   struct row r=rows[j];memset(out,0xa9,sizeof(out));
   uint64_t rc=INVOKE(r.x,r.m,out+8,r.n);calls++;
   if(rc!=r.rc||!all(out,8,0xa9)||!all(out+8+WIDTH,sizeof(out)-8-WIDTH,0xa9))return(void*)2;
   if(rc){if(!all(out,sizeof(out),0xa9))return(void*)3;}else for(unsigned i=0;i<WIDTH/8;i++)if(decode(out+8+8*i)!=r.v[i])return(void*)4;
 }
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)5;
 return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(region==MAP_FAILED)return 4;stack_base=region+page;if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 5;
 pthread_attr_t a;if(pthread_attr_init(&a)||pthread_attr_setguardsize(&a,0)||pthread_attr_setstack(&a,stack_base,16384))return 6;void *address;size_t actual;if(pthread_attr_getstack(&a,&address,&actual)||address!=stack_base||actual!=16384)return 7;
 pthread_t t;void *rc;if(pthread_create(&t,&a,worker,NULL)||pthread_join(t,&rc))return 8;pthread_attr_destroy(&a);if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
 if(!guard_fault(region)||!guard_fault(region+page+16384))return 10;if(munmap(region,16384+2*page))return 11;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":%u,\"stack_guard_faults\":2}\n",calls);return 0;
}
