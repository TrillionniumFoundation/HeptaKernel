// SPDX-License-Identifier: GPL-2.0-only
/* Actual guarded 16KiB user-mode stack for ordinary supplied numeric values. */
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
extern uint64_t native_linux_sched_supplied_xxh64_v1(const void*,size_t,uint64_t,void*,size_t);
static unsigned char *stack_base;
static unsigned calls;
static unsigned char data[4104],out[24];
struct testcase {unsigned n,off;uint64_t seed,expect;};
static const struct testcase rows[]={
{0,0,0x0000000000000000ULL,0xef46db3751d8e999ULL},
{1,1,0x0123456789abcdefULL,0x127be346d4b4ae6bULL},
{3,2,0x0000000000000000ULL,0x6b56f31c2f7fa5c1ULL},
{4,3,0x0123456789abcdefULL,0xc51c1c9d46098e00ULL},
{5,4,0x0000000000000000ULL,0xbaaba9276e9ce586ULL},
{7,5,0x0123456789abcdefULL,0x4ff76b97a44d4101ULL},
{8,6,0x0000000000000000ULL,0x1653cea59f20b2a9ULL},
{9,7,0x0123456789abcdefULL,0x95263885f7ab4fd3ULL},
{15,0,0x0000000000000000ULL,0x75f6c8b8fdb73569ULL},
{16,1,0x0123456789abcdefULL,0x2849acd738bae36cULL},
{17,2,0x0000000000000000ULL,0xb52dbd31ca02a5f5ULL},
{23,3,0x0123456789abcdefULL,0xd7a0d2916f96b6e0ULL},
{24,4,0x0000000000000000ULL,0x7dd32062dc3c9a42ULL},
{25,5,0x0123456789abcdefULL,0x8c98fb6fc66e9455ULL},
{31,6,0x0000000000000000ULL,0x0914faedb077e422ULL},
{32,7,0x0123456789abcdefULL,0x7b6f13489b6870d4ULL},
{33,0,0x0000000000000000ULL,0x3e9cb1235ee63720ULL},
{39,1,0x0123456789abcdefULL,0x78fea1a0c5d86c55ULL},
{40,2,0x0000000000000000ULL,0x67a3a381d763be12ULL},
{41,3,0x0123456789abcdefULL,0xf3c652320f6b55caULL},
{63,4,0x0000000000000000ULL,0x5729d2454fe06fa2ULL},
{64,5,0x0123456789abcdefULL,0x5bc6f3df4cdc9c5fULL},
{65,6,0x0000000000000000ULL,0xb11dd8105d6584e3ULL},
{127,7,0x0123456789abcdefULL,0xb5b3b0b79c8f6c20ULL},
{128,0,0x0000000000000000ULL,0xb974bb8c05739cf5ULL},
{129,1,0x0123456789abcdefULL,0x34bf07193ef185dfULL},
{4095,2,0x0000000000000000ULL,0xdbfd81a7afe91e68ULL},
{4096,3,0x0123456789abcdefULL,0x586c604d88f6ba47ULL}
};
static void *worker(void *unused){
    (void)unused;
    volatile unsigned char reserve[4096];
    for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
    for(unsigned i=0;i<sizeof(data);i++)data[i]=(unsigned char)(i*53+9);
    for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
        struct testcase r=rows[j];uint64_t got=0;
        memset(out,0xa9,sizeof(out));
        if(native_linux_sched_supplied_xxh64_v1(data+r.off,r.n,r.seed,out+8,8))return (void*)2;calls++;
        for(unsigned i=0;i<8;i++)got|=(uint64_t)out[8+i]<<(8*i);
        if(got!=r.expect)return (void*)3;
        for(unsigned i=0;i<8;i++)if(out[i]!=0xa9||out[16+i]!=0xa9)return (void*)4;
    }
    const unsigned lens[4][2]={{4097,8},{0,7},{0,9},{1,0}};
    for(unsigned j=0;j<4;j++){
        memset(out,0xa9,sizeof(out));
        if(native_linux_sched_supplied_xxh64_v1(NULL,lens[j][0],0,out+8,lens[j][1])!=(uint64_t)-22)return(void*)5;calls++;
        for(unsigned i=0;i<sizeof(out);i++)if(out[i]!=0xa9)return (void*)6;
    }
    if(native_linux_sched_supplied_xxh64_v1(NULL,0,0,out+8,8))return (void*)7;calls++;
    uint64_t empty=0;for(unsigned i=0;i<8;i++)empty|=(uint64_t)out[8+i]<<(8*i);
    if(empty!=0xef46db3751d8e999ULL)return (void*)8;
    for(unsigned i=0;i<sizeof(data);i++)if(data[i]!=(unsigned char)(i*53+9))return (void*)9;
    for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)10;
    return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
    struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;
    long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
    unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(region==MAP_FAILED)return 4;stack_base=region+page;
    if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 5;
    pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 6;
    void *address;size_t actual;if(pthread_attr_getstack(&attr,&address,&actual)||address!=stack_base||actual!=16384)return 7;
    pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 8;pthread_attr_destroy(&attr);
    if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
    if(calls!=sizeof(rows)/sizeof(rows[0])+5||!guard_fault(region)||!guard_fault(region+page+16384))return 10;
    if(munmap(region,16384+2*page))return 11;
    printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":%u,\"guard_faults\":2}\n",calls);return 0;
}
