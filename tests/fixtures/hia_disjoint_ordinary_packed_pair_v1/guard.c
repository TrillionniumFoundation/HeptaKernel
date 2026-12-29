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
extern uint64_t native_hia_ordinary_packed_pair_v1(const void*,uint64_t,void*,uint64_t);
extern uint64_t native_hia_ordinary_packed_pair_consumer_v1(const void*,uint64_t,void*,uint64_t);
static unsigned char *stack_base,*input,*output;static unsigned calls;
static uint64_t read_le(const unsigned char*p){uint64_t v=0;for(unsigned i=0;i<8;i++)v|=(uint64_t)p[i]<<(8*i);return v;}
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 uint64_t(*f[])(const void*,uint64_t,void*,uint64_t)={native_hia_ordinary_packed_pair_v1,native_hia_ordinary_packed_pair_consumer_v1};
 for(unsigned side=0;side<2;side++){
  unsigned char *out=output+(side?4096-16:0);const unsigned char *in=input+(side?4096-64:0);
  uint64_t sum=0,mix=0;for(unsigned i=0;i<8;i++){uint64_t v=read_le(in+8*i);sum+=v;mix^=v*(i+1);}
  for(unsigned k=0;k<2;k++){
   if(mprotect(output,4096,PROT_READ|PROT_WRITE))return(void*)2;memset(out,0xa5,16);
   if(f[k](in,64,out,16)!=16||read_le(out)!=sum||read_le(out+8)!=mix)return(void*)3;calls++;
   memset(out,0xa5,16);if(mprotect(output,4096,PROT_READ))return(void*)4;
   if(f[k](in,63,out,16)!=UINT64_C(0x8000000000000000))return(void*)5;calls++;
   if(f[k](in,64,out,15)!=UINT64_C(0x8000000000000000))return(void*)6;calls++;
   for(unsigned j=0;j<16;j++)if(out[j]!=0xa5)return(void*)7;
  }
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
 for(unsigned i=0;i<4096;i++)input[i]=(unsigned char)(i%251);if(mprotect(input,page,PROT_READ))return 6;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 7;
 void *address;size_t size;if(pthread_attr_getstack(&attr,&address,&size)||address!=stack_base||size!=16384)return 8;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 9;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 10;}
 if(calls!=12||!fault(region)||!fault(region+page+16384)||!fault(in)||!fault(in+2*page)||!fault(input)||!fault(out)||!fault(out+2*page)||!fault(output))return 11;
 if(munmap(region,16384+2*page)||munmap(in,3*page)||munmap(out,3*page))return 12;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":12,\"guard_faults\":8}");return 0;
}
