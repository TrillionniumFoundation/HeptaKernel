// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous fixed-point mathematical value tests only. */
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
extern uint64_t native_linux_sched_supplied_fixp_degree_v1(int64_t,uint64_t,void*,size_t);
#ifdef RAD
extern uint64_t native_linux_sched_supplied_fixp_rad_v1(const void*,size_t,void*,size_t,void*,size_t);
#endif
#include "rows.h"
static unsigned char *stack_base,*input;
static unsigned degree_calls,rad_calls;
static unsigned char out[20],scratch[24];
static bool all(const unsigned char *a,size_t n,unsigned char v){for(size_t j=0;j<n;j++)if(a[j]!=v)return false;return true;}
static uint32_t decode(const unsigned char *a){uint32_t v=0;for(unsigned j=0;j<4;j++)v|=(uint32_t)a[j]<<(8*j);return v;}
static bool canary(const unsigned char *a,unsigned n){return all(a,8,0xa9)&&all(a+8+n,8,0xa9);}
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];
 for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 for(unsigned j=0;j<sizeof(degrees)/sizeof(degrees[0]);j++){
   memset(out,0xa9,sizeof(out));const struct degree r=degrees[j];
   uint64_t rc=native_linux_sched_supplied_fixp_degree_v1(r.x,r.mode,out+8,r.len);degree_calls++;
   if(rc!=r.rc||!canary(out,4))return(void*)2;
   if(rc? !all(out,20,0xa9):decode(out+8)!=r.value)return(void*)3;
 }
#ifdef RAD
 for(unsigned j=0;j<sizeof(rad)/sizeof(rad[0]);j++){
    memset(out,0xa9,sizeof(out));memset(scratch,0xa9,sizeof(scratch));
    const struct radrow r=rad[j];const unsigned char *p=input+4096-24*(j+1);
    uint64_t rc=native_linux_sched_supplied_fixp_rad_v1(p,r.il,scratch+8,r.sl,out+8,r.ol);rad_calls++;
    if(rc!=r.rc||!canary(out,4)||!canary(scratch,8))return(void*)4;
    if(rc? !all(out,20,0xa9):decode(out+8)!=r.value)return(void*)5;
    if(r.written?(decode(scratch+8)!=r.v1||decode(scratch+12)!=r.v2):!all(scratch,24,0xa9))return(void*)6;
 }
#endif
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)7;
 return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;
 long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*ir=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED||ir==MAP_FAILED)return 4;
 stack_base=region+page;input=ir+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE))return 5;
#ifdef RAD
 for(unsigned j=0;j<sizeof(rad)/sizeof(rad[0]);j++){unsigned char *p=input+4096-24*(j+1);const struct radrow r=rad[j];uint64_t field[3]={r.x,r.tp,r.mode};for(unsigned i=0;i<24;i++)p[i]=(unsigned char)(field[i/8]>>(8*(i%8)));}
#endif
 if(mprotect(input,4096,PROT_READ))return 6;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 7;
 void *address;size_t actual;if(pthread_attr_getstack(&attr,&address,&actual)||address!=stack_base||actual!=16384)return 8;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 9;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 10;}
 if(!guard_fault(region)||!guard_fault(region+page+16384)||!guard_fault(ir)||!guard_fault(ir+2*page))return 11;
 if(munmap(region,16384+2*page)||munmap(ir,3*page))return 12;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"degree_calls\":%u,\"rad_calls\":%u,\"stack_guard_faults\":2,\"input_guard_faults\":2}\n",degree_calls,rad_calls);return 0;
}
