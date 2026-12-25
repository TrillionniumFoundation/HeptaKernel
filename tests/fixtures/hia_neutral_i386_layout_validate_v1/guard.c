// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
extern uint64_t native_hia_neutral_i386_layout_validate_v1(const void*,uint64_t);
static unsigned char *stack_base,*input;static unsigned calls;
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *in=input+(side?4096-12:0);
  const uint32_t rows[5][3]={{192,320,448},{992,832,960},{192,192,320},{193,320,448},{0xffffffffU,320,448}};
  for(unsigned j=0;j<5;j++){
   if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)2;memcpy(in,rows[j],12);if(mprotect(input,4096,PROT_READ))return(void*)3;
   uint64_t want=j<2?((uint64_t)rows[j][0]|((uint64_t)rows[j][1]<<16)|((uint64_t)rows[j][2]<<32)):UINT64_C(1)<<63;
   if(native_hia_neutral_i386_layout_validate_v1(in,12)!=want||memcmp(in,rows[j],12))return(void*)4;calls++;
  }
  if(native_hia_neutral_i386_layout_validate_v1(NULL,11)!=(UINT64_C(1)<<63)||native_hia_neutral_i386_layout_validate_v1(NULL,13)!=(UINT64_C(1)<<63))return(void*)5;calls+=2;
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)6;return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=14||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(input))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":14,\"guard_faults\":5}");return 0;
}
