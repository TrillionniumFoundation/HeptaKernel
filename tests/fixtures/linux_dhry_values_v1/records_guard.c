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
extern uint64_t native_linux_dhry_proc1_supplied_two_records_v1(void*,uint64_t,int64_t);
extern uint64_t native_linux_dhry_proc3_supplied_peer_v1(uint64_t,int64_t);
static unsigned char *stack_base;static unsigned calls;static unsigned char data[126];
static void set32(unsigned char*p,uint32_t v){memcpy(p,&v,4);}
static uint32_t get32(unsigned char*p){uint32_t v;memcpy(&v,p,4);return v;}
static void *worker(void *unused)
{
    (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
    memset(data,0xa5,sizeof(data));unsigned char*p=data+16;memset(p,0,94);set32(p,1);set32(p+8,2);set32(p+12,40);memcpy(p+16,"DHRYSTONE PROGRAM, SOME STRING",31);
    if(native_linux_dhry_proc1_supplied_two_records_v1(p,94,5)!=0)return (void*)2;calls++;
    if(get32(p)!=1||get32(p+4)!=0||get32(p+8)!=2||get32(p+12)!=17||get32(p+47)!=1||get32(p+51)!=0||get32(p+55)!=1||get32(p+59)!=18||memcmp(p+16,p+63,31))return (void*)3;
    if(native_linux_dhry_proc3_supplied_peer_v1(1,5)!=(UINT64_C(17)<<32|1))return (void*)4;calls++;
    if(native_linux_dhry_proc1_supplied_two_records_v1(p,93,5)!=UINT64_C(0x8000000000000000)||get32(p+12)!=17||get32(p+59)!=18)return (void*)5;calls++;
    if(native_linux_dhry_proc3_supplied_peer_v1(0,5)!=UINT64_C(0x8000000000000000))return (void*)6;calls++;
    for(unsigned i=0;i<16;i++)if(data[i]!=0xa5||data[110+i]!=0xa5)return (void*)7;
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
    if(calls!=4||!guard_fault(region)||!guard_fault(region+page+16384))return 10;
    if(munmap(region,16384+2*page))return 11;
    puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":4,\"guard_faults\":2}");return 0;
}
