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
extern uint64_t native_linux_dhry_fixed_loop_control_v1(void*,uint64_t,void*,uint64_t,void*,uint64_t);
static unsigned char *stack_base;static unsigned calls;static unsigned char arrays[10232],records[126],meta[68];
static void set32(unsigned char*p,uint32_t v){memcpy(p,&v,4);}
static uint32_t get32(unsigned char*p){uint32_t v;memcpy(&v,p,4);return v;}
static void *worker(void *unused)
{
    (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
    unsigned counts[]={1,2,3,16,128,1024};
    for(unsigned j=0;j<6;j++){
        memset(arrays,0xa5,sizeof(arrays));memset(records,0xa5,sizeof(records));memset(meta,0xa5,sizeof(meta));unsigned char*a=arrays+16,*r=records+16,*m=meta+16;memset(a,0,10200);memset(r,0,94);memset(m,0,36);
        set32(a+1828,10);set32(r,1);set32(r+8,2);set32(r+12,40);memcpy(r+16,"DHRYSTONE PROGRAM, SOME STRING",31);set32(m,counts[j]);
        if(native_linux_dhry_fixed_loop_control_v1(a,10200,r,94,m,36))return (void*)2;calls++;
        if(get32(a+1828)!=counts[j]+10||get32(a+32)!=7||get32(r+12)!=17||get32(r+59)!=18||get32(r+55)!=1||memcmp(r+16,r+63,31))return (void*)3;
        const uint32_t want[]={counts[j],5,1,65,66,5,13,7,1};for(unsigned i=0;i<9;i++)if(get32(m+4*i)!=want[i])return (void*)4;
        for(unsigned i=0;i<16;i++)if(arrays[i]!=0xa5||arrays[10216+i]!=0xa5||records[i]!=0xa5||records[110+i]!=0xa5||meta[i]!=0xa5||meta[52+i]!=0xa5)return (void*)5;
    }
    for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)6;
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
    if(calls!=6||!guard_fault(region)||!guard_fault(region+page+16384))return 10;
    if(munmap(region,16384+2*page))return 11;
    puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":6,\"guard_faults\":2}");return 0;
}
