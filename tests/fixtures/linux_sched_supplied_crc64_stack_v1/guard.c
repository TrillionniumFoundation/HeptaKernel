// SPDX-License-Identifier: GPL-2.0-only
/* Ordinary anonymous supplied numerical CRC values, fixed user-mode guards. */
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
typedef uint64_t (*candidate)(const void*,size_t,uint64_t,void*,size_t);
extern uint64_t native_linux_sched_supplied_crc64_be_v1(const void*,size_t,uint64_t,void*,size_t);
extern uint64_t native_linux_sched_supplied_crc64_nvme_v1(const void*,size_t,uint64_t,void*,size_t);
static unsigned char *stack_base,*data;
static unsigned calls;
static unsigned char out[24];
struct row {unsigned n;uint64_t seed,be,nvme;};
static const struct row rows[]={
{0,0x0000000000000000ULL,0x0000000000000000ULL,0x0000000000000000ULL},
{1,0x0123456789abcdefULL,0x62447f0d0bdae541ULL,0x7b558fa229edf998ULL},
{7,0x0000000000000000ULL,0xf0276123fccc6a1aULL,0xfb5d2f93b9cf6438ULL},
{8,0x0123456789abcdefULL,0x039e83fecd5e9689ULL,0x093ed5533d902608ULL},
{9,0x0000000000000000ULL,0xe8acb6a16d1f9a2cULL,0xe7b45ee8b3a947deULL},
{31,0x0123456789abcdefULL,0x0e2bc575be5e533fULL,0xde993f2758ee233dULL},
{32,0x0000000000000000ULL,0x67e5d3b4cf88981aULL,0x9113dd4308b3328fULL},
{63,0x0123456789abcdefULL,0x4d8db0b063418d36ULL,0x78ede40bb2836ffaULL},
{64,0x0000000000000000ULL,0x1573916b60ebd9c7ULL,0x50efb8be952adae8ULL},
{127,0x0123456789abcdefULL,0xf47a59ad39fae6fcULL,0x5aaac01ba612635fULL},
{4096,0x0000000000000000ULL,0x0f64530f426757efULL,0x66c6bef9f354a6c6ULL},
{8192,0x0123456789abcdefULL,0x2c732b1992c2d740ULL,0x772ad0d71c84806fULL},
{16383,0x0000000000000000ULL,0x4c35c1b0ea74e48eULL,0x0ed568ccb84c0067ULL},
{16384,0x0123456789abcdefULL,0xb91ac88a29528aaeULL,0x449acc7814f6470cULL}
};
static uint64_t decode(void){uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)out[8+i]<<(8*i);return v;}
static void *worker(void *unused){
    (void)unused;volatile unsigned char reserve[4096];
    for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
    if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
    candidate fs[2]={native_linux_sched_supplied_crc64_be_v1,native_linux_sched_supplied_crc64_nvme_v1};
    for(unsigned f=0;f<2;f++){
        for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
            struct row r=rows[j];memset(out,0xa9,sizeof(out));
            if(fs[f](data+16384-r.n,r.n,r.seed,out+8,8))return (void*)2;calls++;
            if(decode()!=(f?r.nvme:r.be))return (void*)3;
            for(unsigned i=0;i<8;i++)if(out[i]!=0xa9||out[16+i]!=0xa9)return (void*)4;
        }
        const unsigned lens[4][2]={{16385,8},{0,7},{0,9},{1,0}};
        for(unsigned j=0;j<4;j++){
            memset(out,0xa9,sizeof(out));
            if(fs[f](NULL,lens[j][0],0,out+8,lens[j][1])!=(uint64_t)-22)return (void*)5;calls++;
            for(unsigned i=0;i<sizeof(out);i++)if(out[i]!=0xa9)return (void*)6;
        }
        if(fs[f](NULL,0,UINT64_MAX,out+8,8)||decode()!=UINT64_MAX)return (void*)7;calls++;
    }
    for(unsigned i=0;i<16384;i++)if(data[i]!=(unsigned char)(i*53+9))return (void*)8;
    for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)9;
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
    if(calls!=2*(sizeof(rows)/sizeof(rows[0])+5)||!guard_fault(region)||!guard_fault(region+page+16384)||!guard_fault(dr)||!guard_fault(dr+page+16384))return 11;
    if(munmap(region,16384+2*page)||munmap(dr,16384+2*page))return 12;
    printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"read_only_input_bytes\":16384,\"actual_calls\":%u,\"stack_guard_faults\":2,\"input_guard_faults\":2}\n",calls);return 0;
}
