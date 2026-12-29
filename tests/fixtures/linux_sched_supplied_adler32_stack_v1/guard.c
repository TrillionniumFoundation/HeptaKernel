// SPDX-License-Identifier: GPL-2.0-only
/* Ordinary anonymous supplied mathematical checksum, fixed host guards. */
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
extern uint64_t native_linux_sched_supplied_adler32_v1(const void*,size_t,uint64_t,uint64_t,void*,size_t);
static unsigned char *stack_base,*data;
static unsigned calls;
static unsigned char out[20];
struct row {unsigned n;uint64_t seed;unsigned result;};
static const struct row rows[]={
{0,0xffffffffffffffffULL,0xffffffffU},
{1,0x12345678fffffff1ULL,0x00e200d4U},
{15,0x0000000000000001ULL,0x3e8f07b0U},
{16,0xffffffffffffffffULL,0x4afe0876U},
{17,0x12345678fffffff1ULL,0x52e208ecU},
{5551,0x0000000000000001ULL,0xee0fcdf6U},
{5552,0xffffffffffffffffULL,0xff10ce9cU},
{5553,0x12345678fffffff1ULL,0x490ccef2U},
{11103,0x0000000000000001ULL,0xdb749c03U},
{11104,0xffffffffffffffffULL,0x02599c39U},
{11105,0x12345678fffffff1ULL,0xfdc79d1fU},
{16384,0x0000000000000001ULL,0x8586e1d2U}
};
static uint32_t decode(void){uint32_t v=0;for(unsigned i=0;i<4;i++)v|=(uint32_t)out[8+i]<<(8*i);return v;}
static bool canary(void){for(unsigned i=0;i<8;i++)if(out[i]!=0xa9||out[12+i]!=0xa9)return false;return true;}
static void *worker(void *unused){
    (void)unused;volatile unsigned char reserve[4096];
    for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
    for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
        struct row r=rows[j];memset(out,0xa9,sizeof(out));
        if(native_linux_sched_supplied_adler32_v1(data+16384-r.n,r.n,r.seed,0,out+8,4))return(void*)2;calls++;
        if(decode()!=r.result||!canary())return(void*)3;
    }
    const uint64_t null_lens[4]={0,1,16384,UINT32_MAX};
    for(unsigned j=0;j<4;j++){
        memset(out,0xa9,sizeof(out));
        if(native_linux_sched_supplied_adler32_v1(NULL,null_lens[j],UINT64_MAX,1,out+8,4))return(void*)4;calls++;
        if(decode()!=1||!canary())return(void*)5;
    }
    const uint64_t malformed[5][3]={{16385,0,4},{4294967296ULL,1,4},{0,2,4},{0,0,3},{0,1,5}};
    for(unsigned j=0;j<5;j++){
        memset(out,0xa9,sizeof(out));
        if(native_linux_sched_supplied_adler32_v1(NULL,malformed[j][0],0,malformed[j][1],out+8,malformed[j][2])!=(uint64_t)-22)return(void*)6;calls++;
        for(unsigned i=0;i<sizeof(out);i++)if(out[i]!=0xa9)return(void*)7;
    }
    if(native_linux_sched_supplied_adler32_v1(NULL,0,UINT64_MAX,0,out+8,4)||decode()!=UINT32_MAX)return(void*)8;calls++;
    for(unsigned i=0;i<16384;i++)if(data[i]!=(unsigned char)(i*53+9))return(void*)9;
    for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)10;
    return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;
 long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*dr=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED||dr==MAP_FAILED)return 4;stack_base=region+page;data=dr+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(data,16384,PROT_READ|PROT_WRITE))return 5;
 for(unsigned i=0;i<16384;i++)data[i]=(unsigned char)(i*53+9);
 if(mprotect(data,16384,PROT_READ))return 6;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 7;
 void *address;size_t actual;if(pthread_attr_getstack(&attr,&address,&actual)||address!=stack_base||actual!=16384)return 8;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 9;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 10;}
 if(calls!=sizeof(rows)/sizeof(rows[0])+10||!guard_fault(region)||!guard_fault(region+page+16384)||!guard_fault(dr)||!guard_fault(dr+page+16384))return 11;
 if(munmap(region,16384+2*page)||munmap(dr,16384+2*page))return 12;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"read_only_input_bytes\":16384,\"actual_calls\":%u,\"stack_guard_faults\":2,\"input_guard_faults\":2}\n",calls);return 0;
}
