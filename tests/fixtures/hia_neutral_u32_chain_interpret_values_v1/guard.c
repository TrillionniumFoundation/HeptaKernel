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
extern uint64_t native_hia_neutral_u32_chain_interpret_values_v1(uint64_t,const void*,uint64_t,uint32_t);
#define F native_hia_neutral_u32_chain_interpret_values_v1
#define BAD (UINT64_C(1)<<63)
static unsigned char *stack_base,*input;static unsigned calls;
static uint32_t model(uint32_t x){
 for(unsigned j=0;j<16;j++){uint32_t v=0x01020304U*(j+1);switch(j%5){case 0:x+=v;break;case 1:x^=v;break;case 2:x&=v;break;case 3:x|=v;break;case 4:x-=v;break;}}return x;
}
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *in=input+(side?4096-80:0);
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)2;
  for(unsigned j=0;j<16;j++){in[5*j]=j%5;uint32_t v=0x01020304U*(j+1);for(unsigned k=0;k<4;k++)in[5*j+1+k]=(unsigned char)(v>>(8*k));}
  if(mprotect(input,4096,PROT_READ))return(void*)3;
  if(F(0,NULL,0,0xdeadbeefU)!=0xdeadbeefU)return(void*)4;
  calls++;
  if(F(16,in,80,0xdeadbeefU)!=model(0xdeadbeefU))return(void*)5;
  calls++;
  if(F(17,NULL,85,0)!=BAD||F(UINT64_MAX,NULL,0,0)!=BAD||F(16,NULL,79,0)!=BAD||F(0,NULL,1,0)!=BAD)return(void*)6;
  calls+=4;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)7;
  in[75]=5;
  if(mprotect(input,4096,PROT_READ)||F(16,in,80,0)!=BAD)return(void*)8;
  calls++;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)9;
  in[75]=0;in[0]=255;
  if(mprotect(input,4096,PROT_READ)||F(16,in,80,0)!=BAD)return(void*)10;
  calls++;
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)11;
 return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=16||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(input))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":16,\"guard_faults\":5}");return 0;
}
