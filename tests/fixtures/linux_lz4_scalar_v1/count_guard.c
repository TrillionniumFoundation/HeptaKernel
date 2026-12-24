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
extern uint64_t native_linux_lz4_count_supplied_values_v1(const void*,uint64_t,const void*,uint64_t,uint64_t,uint64_t);
static unsigned char *stack_base,*a_page,*b_page;static unsigned calls;
static void *worker(void *unused)
{
    (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
    unsigned lengths[]={0,1,3,4,7,8,4096};
    for(unsigned j=0;j<7;j++)for(unsigned q=0;q<4;q++){
        unsigned n=lengths[j],expected=n?n-1:0;
        if(native_linux_lz4_count_supplied_values_v1(a_page+4096-n,n,b_page+4096-n,n,n,q)!=expected)return(void*)2;calls++;
    }
    if(native_linux_lz4_count_supplied_values_v1(a_page,4096,a_page,4096,4096,0)!=4096)return(void*)3;calls++;
    if(native_linux_lz4_count_supplied_values_v1(a_page,7,b_page,8,8,0)!=UINT64_C(0x8000000000000000))return(void*)4;calls++;
    for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)5;
    return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void)
{
    struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
    unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(region==MAP_FAILED)return 4;stack_base=region+page;
    if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 5;
    a_page=mmap(NULL,8192,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);b_page=mmap(NULL,8192,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    if(a_page==MAP_FAILED||b_page==MAP_FAILED||mprotect(a_page,4096,PROT_READ|PROT_WRITE)||mprotect(b_page,4096,PROT_READ|PROT_WRITE))return 11;
    for(unsigned i=0;i<4096;i++)a_page[i]=b_page[i]=(unsigned char)(i*53+9);b_page[4095]^=1;
    if(mprotect(a_page,4096,PROT_READ)||mprotect(b_page,4096,PROT_READ))return 12;
    pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 6;
    void *address;size_t actual;if(pthread_attr_getstack(&attr,&address,&actual)||address!=stack_base||actual!=16384)return 7;
    pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 8;pthread_attr_destroy(&attr);
    if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
    if(calls!=30||!guard_fault(region)||!guard_fault(region+page+16384)||!guard_fault(a_page+4096)||!guard_fault(b_page+4096))return 10;
    if(munmap(a_page,8192)||munmap(b_page,8192)||munmap(region,16384+2*page))return 11;
    puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":30,\"guard_faults\":4}");return 0;
}
