// SPDX-License-Identifier: GPL-2.0-only
/* Ordinary anonymous input/output word-vector NOT/blend arithmetic, no real bitmap. */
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
extern uint64_t native_linux_sched_supplied_word_vector_not_blend_v1(const void*,size_t,uint64_t,uint64_t,void*,size_t);
struct row {uint64_t nbits,mode,il,ol,insize,size,expected_offset,rc,empty_input;};
#include "rows.h"
static unsigned char *stack_base,*data;
static unsigned char output[4112];
static unsigned calls;
static bool all(const unsigned char *a,size_t n,unsigned char v){for(size_t j=0;j<n;j++)if(a[j]!=v)return false;return true;}
static unsigned char value(unsigned i){return(unsigned char)(i*73+(i>>3)*17+17);}
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
    struct row r=rows[j];memset(output,0xa9,sizeof(output));
    const void *p=r.empty_input?NULL:data+12288-r.insize;
    uint64_t rc=native_linux_sched_supplied_word_vector_not_blend_v1(p,r.il,r.nbits,r.mode,output+8,r.ol);calls++;
    if(rc!=r.rc||!all(output,8,0xa9)||!all(output+8+r.size,sizeof(output)-8-r.size,0xa9))return(void*)2;
    if(rc){if(!all(output,sizeof(output),0xa9))return(void*)3;}
    else for(unsigned i=0;i<r.size;i++)if(output[i+8]!=expected[r.expected_offset+i])return(void*)4;
 }
 for(unsigned i=0;i<12288;i++)if(data[i]!=value(i))return(void*)5;
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)6;
 return NULL;
}
static bool fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*ir=mmap(NULL,5*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED||ir==MAP_FAILED)return 4;stack_base=region+page;data=ir+page;if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(data,12288,PROT_READ|PROT_WRITE))return 5;
 for(unsigned i=0;i<12288;i++)data[i]=value(i);if(mprotect(data,12288,PROT_READ))return 6;
 pthread_attr_t a;if(pthread_attr_init(&a)||pthread_attr_setguardsize(&a,0)||pthread_attr_setstack(&a,stack_base,16384))return 7;
 void *address;size_t actual;if(pthread_attr_getstack(&a,&address,&actual)||address!=stack_base||actual!=16384)return 8;
 pthread_t t;void *rc;if(pthread_create(&t,&a,worker,NULL)||pthread_join(t,&rc))return 9;pthread_attr_destroy(&a);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 10;}
 if(!fault(region)||!fault(region+page+16384)||!fault(ir)||!fault(ir+4*page)||!fault(data))return 11;
 if(munmap(region,16384+2*page)||munmap(ir,5*page))return 12;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"read_only_input_bytes\":12288,\"actual_calls\":%u,\"stack_guard_faults\":2,\"input_guard_faults\":2,\"read_only_input_write_faults\":1}\n",calls);return 0;
}
