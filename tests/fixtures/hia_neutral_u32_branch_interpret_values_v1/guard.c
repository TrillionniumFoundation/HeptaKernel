// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
extern uint64_t native_hia_neutral_u32_branch_interpret_values_v1(const void*,uint64_t,uint32_t);
#define F native_hia_neutral_u32_branch_interpret_values_v1
#define BAD (UINT64_C(1)<<63)
static unsigned char *stack_base,*input;static unsigned calls;
static uint32_t model(uint32_t x){
 unsigned begin=x<0x12345678U?0:8;
 for(unsigned j=begin;j<begin+8;j++){uint32_t v=0x01020304U*(j+1);switch(j%5){case 0:x+=v;break;case 1:x^=v;break;case 2:x&=v;break;case 3:x|=v;break;case 4:x-=v;break;}}return x;
}
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *in=input+(side?4096-86:0);
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)2;
  in[0]=8;in[1]=8;for(unsigned k=0;k<4;k++)in[2+k]=(unsigned char)(0x12345678U>>(8*k));
  for(unsigned j=0;j<16;j++){in[6+5*j]=j%5;uint32_t v=0x01020304U*(j+1);for(unsigned k=0;k<4;k++)in[7+5*j+k]=(unsigned char)(v>>(8*k));}
  if(mprotect(input,4096,PROT_READ))return(void*)3;
  if(F(in,86,0)!=model(0)||F(in,86,0x12345678U)!=model(0x12345678U)||F(in,86,UINT32_MAX)!=model(UINT32_MAX))return(void*)4;
  calls+=3;
  if(F(NULL,0,0)!=BAD||F(NULL,5,0)!=BAD||F(NULL,87,0)!=BAD||F(NULL,UINT64_MAX,0)!=BAD||F(in,85,0)!=BAD)return(void*)5;
  calls+=5;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)6;
  in[81]=5;
  if(mprotect(input,4096,PROT_READ)||F(in,86,0)!=BAD)return(void*)7;
  calls++;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)8;
  in[81]=0;in[6]=255;
  if(mprotect(input,4096,PROT_READ)||F(in,86,UINT32_MAX)!=BAD)return(void*)9;
  calls++;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)10;
  in[0]=9;
  if(mprotect(input,4096,PROT_READ)||F(in,86,0)!=BAD)return(void*)11;
  calls++;
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)12;
 return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=22||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(input))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":22,\"guard_faults\":5}");return 0;
}
