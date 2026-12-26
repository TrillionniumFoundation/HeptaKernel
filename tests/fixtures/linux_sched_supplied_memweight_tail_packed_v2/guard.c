// SPDX-License-Identifier: GPL-2.0-only
/* Synthetic anonymous supplied byte values in an ordinary host guard only. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
extern uint64_t native_linux_sched_supplied_memweight_v1(const void*,size_t);
static unsigned char *stack_base,*input;static unsigned calls;
static const unsigned lengths[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,63,64,65,127,128,129,4095,4096};
static uint64_t expected(unsigned n){uint64_t s=0;for(unsigned j=4096-n;j<4096;j++){uint8_t x=(uint8_t)(j*73+(j>>3)*17+11);for(unsigned k=0;k<8;k++)s+=(x>>k)&1;}return s;}
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned i=0;i<sizeof(lengths)/sizeof(lengths[0]);i++){unsigned n=lengths[i];if(native_linux_sched_supplied_memweight_v1(n?input+4096-n:NULL,n)!=expected(n))return(void*)2;calls++;}
 if(native_linux_sched_supplied_memweight_v1(NULL,4097)!=UINT64_MAX||native_linux_sched_supplied_memweight_v1(NULL,65536)!=UINT64_MAX||native_linux_sched_supplied_memweight_v1(NULL,UINT64_MAX)!=UINT64_MAX)return(void*)3;calls+=3;
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)4;return NULL;
}
static bool fault(unsigned char*p,bool write){pid_t c=fork();if(c<0)return false;if(c==0){if(write)*(volatile unsigned char*)p=1;else{volatile unsigned char z=*(volatile unsigned char*)p;(void)z;}_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char*reg=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);unsigned char*ir=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(reg==MAP_FAILED||ir==MAP_FAILED)return 4;
 stack_base=reg+page;input=ir+page;if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,page,PROT_READ|PROT_WRITE))return 5;for(unsigned j=0;j<4096;j++)input[j]=(uint8_t)(j*73+(j>>3)*17+11);if(mprotect(input,page,PROT_READ))return 6;
 pthread_attr_t a;if(pthread_attr_init(&a)||pthread_attr_setguardsize(&a,0)||pthread_attr_setstack(&a,stack_base,16384))return 7;void*addr;size_t size;if(pthread_attr_getstack(&a,&addr,&size)||addr!=stack_base||size!=16384)return 8;
 pthread_t t;void*rc;if(pthread_create(&t,&a,worker,NULL)||pthread_join(t,&rc)||rc)return 9;pthread_attr_destroy(&a);
 if(!fault(reg,true)||!fault(reg+page+16384,true)||!fault(ir,false)||!fault(ir+2*page,false)||!fault(input,true))return 10;if(munmap(reg,16384+2*page)||munmap(ir,3*page))return 11;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"read_only_input_bytes\":4096,\"actual_calls\":%u,\"stack_guard_faults\":2,\"input_guard_faults\":2,\"read_only_input_write_faults\":1}\n",calls);return 0;
}
