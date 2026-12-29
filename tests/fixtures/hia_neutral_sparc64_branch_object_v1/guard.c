// SPDX-License-Identifier: GPL-2.0-only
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
extern uint64_t native_hia_neutral_sparc64_branch_object_v1(const void*,uint64_t,void*,uint64_t);
static unsigned char *stack_base,*input,*output;static unsigned calls;
static const unsigned char expected[640]={127,69,76,70,2,2,1,0,0,0,0,0,0,0,0,0,0,1,0,43,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,2,0,64,0,0,0,0,0,64,0,6,0,4,128,162,47,255,26,96,0,8,1,0,0,0,144,2,32,1,144,10,63,255,144,18,32,0,144,26,48,0,129,195,224,8,1,0,0,0,144,2,47,255,144,10,48,0,144,18,32,17,144,26,63,255,129,195,224,8,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,18,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,60,0,95,95,111,114,100,105,110,97,114,121,95,115,112,97,114,99,95,98,114,97,110,99,104,0,0,46,116,101,120,116,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116,114,116,97,98,0,46,110,111,116,101,46,71,78,85,45,115,116,97,99,107,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0,0,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,60,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,0,0,0,0,0,0,0,0,0,0,0,7,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,128,0,0,0,0,0,0,0,48,0,0,0,3,0,0,0,1,0,0,0,0,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,15,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,176,0,0,0,0,0,0,0,25,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,23,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,201,0,0,0,0,0,0,0,49,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,33,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,250,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0};
static const unsigned char wire[28]={255,15,4,4,0,1,0,1,255,31,2,0,0,3,0,16,0,255,15,1,0,16,2,17,0,3,255,31};
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *out=output+(side?4096-640:0);const unsigned char *in=input+(side?4096-28:0);
  if(mprotect(output,4096,PROT_READ|PROT_WRITE))return(void*)2;memset(out,0xa5,640);
  if(native_hia_neutral_sparc64_branch_object_v1(in,28,out,640)!=640||memcmp(out,expected,640))return(void*)3;calls++;
  memset(out,0xa5,640);if(mprotect(output,4096,PROT_READ))return(void*)4;
  if(native_hia_neutral_sparc64_branch_object_v1(in,27,out,640)!=UINT64_C(0x8000000000000000))return(void*)5;calls++;
  if(native_hia_neutral_sparc64_branch_object_v1(in,28,out,639)!=UINT64_C(0x8000000000000000))return(void*)6;calls++;
  for(unsigned i=0;i<640;i++)if(out[i]!=0xa5)return(void*)7;
 }
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)8;
 return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void)
{
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*in=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*out=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED||in==MAP_FAILED||out==MAP_FAILED)return 4;stack_base=region+page;input=in+page;output=out+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,page,PROT_READ|PROT_WRITE)||mprotect(output,page,PROT_READ|PROT_WRITE))return 5;
 memset(input,0,4096);memcpy(input,wire,28);memcpy(input+4096-28,wire,28);if(mprotect(input,page,PROT_READ))return 6;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 7;
 void *address;size_t size;if(pthread_attr_getstack(&attr,&address,&size)||address!=stack_base||size!=16384)return 8;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 9;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 10;}
 if(calls!=6||!fault(region)||!fault(region+page+16384)||!fault(in)||!fault(in+2*page)||!fault(input)||!fault(out)||!fault(out+2*page)||!fault(output))return 11;
 if(munmap(region,16384+2*page)||munmap(in,3*page)||munmap(out,3*page))return 12;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":6,\"guard_faults\":8}");return 0;
}
