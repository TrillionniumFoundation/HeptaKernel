// SPDX-License-Identifier: GPL-2.0-only
/* Fixed user-space stack on public deterministic supplied numbers, no system RNG. */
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
extern uint64_t native_linux_dhry_proc8_supplied_v1(void*,uint64_t,int64_t,int64_t);
static unsigned char *stack_base;static unsigned calls;static uint32_t data[2552];
static void *worker(void *unused)
{
    (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
    data[0]=0x12345678;data[2551]=0x87654321;uint32_t*a=data+1;a[50+8*50+7]=10;
    for(unsigned i=0;i<128;i++){if(native_linux_dhry_proc8_supplied_v1(a,10200,3,7)!=5)return (void*)2;calls++;}
    for(unsigned j=0;j<2550;j++){
        unsigned expected=0;
        if(j==8||j==9||j==50+28*50+8)expected=7;
        if(j==38||j==50+8*50+8||j==50+8*50+9)expected=8;
        if(j==50+8*50+7)expected=138;
        if(a[j]!=expected)return (void*)3;
    }
    if(native_linux_dhry_proc8_supplied_v1(a,10200,15,7)!=UINT64_C(0x8000000000000000))return (void*)4;calls++;
    if(native_linux_dhry_proc8_supplied_v1(a,10199,3,7)!=UINT64_C(0x8000000000000000))return (void*)5;calls++;
    if(data[0]!=0x12345678||data[2551]!=0x87654321||a[50+8*50+7]!=138)return (void*)6;
    for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)7;
    return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void)
{
    struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
    unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(region==MAP_FAILED)return 4;stack_base=region+page;
    if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 5;
    pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 6;
    void *address;size_t actual;if(pthread_attr_getstack(&attr,&address,&actual)||address!=stack_base||actual!=16384)return 7;
    pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 8;pthread_attr_destroy(&attr);
    if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
    if(calls!=130||!guard_fault(region)||!guard_fault(region+page+16384))return 10;
    if(munmap(region,16384+2*page))return 11;
    puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":130,\"guard_faults\":2}");return 0;
}
