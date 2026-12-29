// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include "model.h"
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
extern void *neutral_call_sret(void*,const uint64_t*);
static unsigned char *stack_base,*input,*output;static unsigned calls;
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  uint64_t *in=(uint64_t*)(input+(side?4096-64:0));unsigned char *o=output+(side?4096-24:0);
  for(unsigned pattern=0;pattern<3;pattern++){
   if(mprotect(input,4096,PROT_READ|PROT_WRITE)||mprotect(output,4096,PROT_READ|PROT_WRITE))return(void*)2;
   uint64_t v[8]={0};for(unsigned j=0;j<8;j++)v[j]=pattern==0?0:pattern==1?UINT64_MAX:(0x1122334455ULL*(j+1));
   memcpy(in,v,64);memset(output,0xa5,4096);
   if(mprotect(input,4096,PROT_READ))return(void*)3;
   triple want=model(v[0],v[1],v[2],v[3],v[4],v[5],v[6],v[7]);
   if(neutral_call_sret(o,in)!=o||memcmp(o,&want,24)||memcmp(in,v,64))return(void*)4;calls++;
   for(unsigned j=0;j<4096;j++)if((output+j<o||output+j>=o+24)&&output[j]!=0xa5)return(void*)5;
  }
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)6;return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED||b==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;output=b+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE)||mprotect(output,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(mprotect(output,4096,PROT_READ)||calls!=6||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(input)||!fault(b)||!fault(b+8192)||!fault(output))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":6,\"guard_faults\":8}");return 0;
}
