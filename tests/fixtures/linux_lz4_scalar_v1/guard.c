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
extern uint64_t native_linux_lz4_hash4_supplied_v1(uint64_t,uint64_t);
extern uint64_t native_linux_lz4_hash5_supplied_v1(uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_lz4_common_bytes_supplied_v1(uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_lz4_hash_position_supplied_v1(const void*,uint64_t,uint64_t,uint64_t);
static unsigned char *stack_base;static unsigned calls;static const unsigned char data[8]={0,1,2,3,4,5,6,7};
static void *worker(void *unused)
{
    (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
    if(native_linux_lz4_hash4_supplied_v1(0x9abcdef0,2)!=2288)return(void*)2;calls++;
    if(native_linux_lz4_hash5_supplied_v1(UINT64_C(0x123456789abcdef0),1,0)!=1445)return(void*)3;calls++;
    if(native_linux_lz4_hash5_supplied_v1(UINT64_C(0x123456789abcdef0),2,1)!=4410)return(void*)4;calls++;
    if(native_linux_lz4_common_bytes_supplied_v1(0x12340000,32,0)!=2)return(void*)5;calls++;
    if(native_linux_lz4_common_bytes_supplied_v1(UINT64_C(0x0000000000123400),64,1)!=5)return(void*)6;calls++;
    const unsigned expected[4]={378,3139,989,3124};for(unsigned i=0;i<4;i++){if(native_linux_lz4_hash_position_supplied_v1(data,8,1,i)!=expected[i])return(void*)7;calls++;}
    if(native_linux_lz4_common_bytes_supplied_v1(0,64,0)!=UINT64_C(0x8000000000000000))return(void*)8;calls++;
    if(native_linux_lz4_hash_position_supplied_v1(data,7,1,0)!=UINT64_C(0x8000000000000000))return(void*)9;calls++;
    for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)10;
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
    if(calls!=11||!guard_fault(region)||!guard_fault(region+page+16384))return 10;
    if(munmap(region,16384+2*page))return 11;
    puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":11,\"guard_faults\":2}");return 0;
}
