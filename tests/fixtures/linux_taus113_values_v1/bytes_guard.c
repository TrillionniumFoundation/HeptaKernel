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
extern uint64_t native_linux_taus113_supplied_bytes_v1(uint64_t,uint64_t,void*,uint64_t,uint64_t);
static unsigned char *stack_base;static unsigned calls;static unsigned char output[4144];
static uint64_t hash(unsigned n){uint64_t h=UINT64_C(14695981039346656037);for(unsigned i=0;i<n;i++)h=(h^output[i+16])*UINT64_C(1099511628211);return h;}
static void *worker(void *unused)
{
    (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
    const uint64_t ab=UINT64_C(0x9abcdef012345678),cd=UINT64_C(0x0fedcba987654321);
    const unsigned count[4]={0,3,4093,4096};
    const uint64_t expected[4][2]={{UINT64_C(0x3c7423242927efd5),UINT64_C(0x3c7423242927efd5)},{UINT64_C(0x3efa76d050d58f6b),UINT64_C(0x3efa76d050d58f6b)},{UINT64_C(0xa11d94556f2d23f),UINT64_C(0x4ed61386d8b2d123)},{UINT64_C(0x8d9e41fdd8490591),UINT64_C(0xc62a3c0da7fa44a3)}};
    for(unsigned i=0;i<4;i++)for(unsigned q=0;q<2;q++){
        memset(output,0xa5,sizeof(output));unsigned n=count[i]+16;
        if(native_linux_taus113_supplied_bytes_v1(ab,cd,output+16,n,q)||hash(n)!=expected[i][q])return (void*)2;calls++;
        for(unsigned j=0;j<16;j++)if(output[j]!=0xa5)return (void*)3;
        for(unsigned j=n+16;j<sizeof(output);j++)if(output[j]!=0xa5)return (void*)4;
    }
    memset(output,0xa5,sizeof(output));
    if(native_linux_taus113_supplied_bytes_v1(ab,cd,output+16,4113,0)!=UINT64_C(0x8000000000000000))return (void*)5;calls++;
    if(native_linux_taus113_supplied_bytes_v1(ab,cd,output+16,4112,2)!=UINT64_C(0x8000000000000000))return (void*)6;calls++;
    for(unsigned i=0;i<sizeof(output);i++)if(output[i]!=0xa5)return (void*)7;
    for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)8;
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
    if(calls!=10||!guard_fault(region)||!guard_fault(region+page+16384))return 10;
    if(munmap(region,16384+2*page))return 11;
    puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":10,\"guard_faults\":2}");return 0;
}
