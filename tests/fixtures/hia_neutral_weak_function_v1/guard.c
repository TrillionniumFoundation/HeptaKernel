// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <signal.h>
extern uint64_t native_hia_neutral_weak_function_binding_v1(const void*,uint64_t,const void*,uint64_t,void*,uint64_t);
extern const unsigned char fixture_start[], fixture_end[];
__asm__(".section .rodata\n.global fixture_start\n.global fixture_end\nfixture_start:\n.incbin \"provider-a.o\"\nfixture_end:\n.previous\n");
static unsigned char *stack_base,*input,*ref,*out;static unsigned calls;
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned off=side?4096-1256:0;unsigned char *in=input+off,*r=ref+off,*o=out+off;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE)||mprotect(ref,4096,PROT_READ|PROT_WRITE)||mprotect(out,4096,PROT_READ|PROT_WRITE))return(void*)2;
  memcpy(in,fixture_start,1256);memcpy(r,fixture_start,1256);memset(o,0xa5,1256);
  if(mprotect(input,4096,PROT_READ)||mprotect(ref,4096,PROT_READ))return(void*)3;
  if(native_hia_neutral_weak_function_binding_v1(in,1256,r,1256,o,1256)!=1256||o[268]!=34||memcmp(o,fixture_start,268)||memcmp(o+269,fixture_start+269,987))return(void*)4;calls++;
  memset(o,0xa5,1256);if(mprotect(out,4096,PROT_READ))return(void*)5;
  if(native_hia_neutral_weak_function_binding_v1(NULL,1255,NULL,1256,o,1256)!=UINT64_C(0x8000000000000000))return(void*)6;calls++;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)7;in[1255]^=1;if(mprotect(input,4096,PROT_READ))return(void*)7;
  if(native_hia_neutral_weak_function_binding_v1(in,1256,r,1256,o,1256)!=UINT64_C(0x8000000000000000))return(void*)8;calls++;
  for(unsigned i=0;i<1256;i++)if(o[i]!=0xa5)return(void*)9;
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)10;return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096||fixture_end-fixture_start!=1256)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*c=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED||b==MAP_FAILED||c==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;ref=b+4096;out=c+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE)||mprotect(ref,4096,PROT_READ|PROT_WRITE)||mprotect(out,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=6||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(input)||!fault(b)||!fault(b+8192)||!fault(ref)||!fault(c)||!fault(c+8192)||!fault(out))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":6,\"guard_faults\":11}");return 0;
}
