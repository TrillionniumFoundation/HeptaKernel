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
extern uint64_t native_linux_crc4_supplied_values_v1(uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_crc7_be_supplied_values_v1(const void*,uint64_t,uint64_t);
static unsigned char *stack_base;static unsigned calls;static unsigned char data[16384];
static void *worker(void *unused)
{
    (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
    for(unsigned i=0;i<sizeof(data);i++)data[i]=(unsigned char)(i*53+9);
    if(native_linux_crc4_supplied_values_v1(3,UINT64_C(0x123456789abcdef0),63)!=0)return (void*)2;calls++;
    if(native_linux_crc4_supplied_values_v1(15,UINT64_MAX,63)!=4)return (void*)3;calls++;
    if(native_linux_crc4_supplied_values_v1(0,15,4)!=3)return (void*)4;calls++;
    if(native_linux_crc4_supplied_values_v1(0,0,64)!=UINT64_C(0x8000000000000000))return (void*)5;calls++;
    if(native_linux_crc7_be_supplied_values_v1("123456789",9,0)!=0xea)return (void*)6;calls++;
    if(native_linux_crc7_be_supplied_values_v1(data,16384,0xaa)!=0xaa)return (void*)7;calls++;
    if(native_linux_crc7_be_supplied_values_v1(data,16,0xaa)!=0x5e)return (void*)8;calls++;
    if(native_linux_crc7_be_supplied_values_v1(data,16385,0)!=UINT64_C(0x8000000000000000))return (void*)9;calls++;
    for(unsigned i=0;i<sizeof(data);i++)if(data[i]!=(unsigned char)(i*53+9))return (void*)10;
    for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)11;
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
    if(calls!=8||!guard_fault(region)||!guard_fault(region+page+16384))return 10;
    if(munmap(region,16384+2*page))return 11;
    puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":8,\"guard_faults\":2}");return 0;
}
