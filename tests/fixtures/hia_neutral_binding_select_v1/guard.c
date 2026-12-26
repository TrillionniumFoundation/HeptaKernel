// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
extern uint64_t native_hia_neutral_binding_select_v1(const void*,uint64_t);
static unsigned char *stack_base,*input;static unsigned calls;
#define BASE UINT64_C(0x8000000000000000)
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *p=input+(side?4096-16:0);
  for(unsigned mode=0;mode<5;mode++){
   if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)2;memset(p,2,16);uint64_t want=0;
   if(mode==1){p[15]=1;want=15;}if(mode==2){p[0]=p[15]=1;want=BASE+2;}if(mode==3){p[0]=p[14]=1;p[15]=3;want=BASE+1;}if(mode==4){p[0]=0;want=BASE+1;}
   if(mprotect(input,4096,PROT_READ))return(void*)3;
   if(native_hia_neutral_binding_select_v1(p,16)!=want)return(void*)4;calls++;
  }
  if(native_hia_neutral_binding_select_v1(NULL,0)!=BASE+3||native_hia_neutral_binding_select_v1(NULL,17)!=BASE+1)return(void*)5;calls+=2;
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
