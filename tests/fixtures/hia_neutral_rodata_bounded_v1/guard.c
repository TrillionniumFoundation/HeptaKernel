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
extern uint64_t native_hia_neutral_rodata_bounded_v1(const void*,uint64_t,void*,uint64_t);
static unsigned char *stack_base,*input,*output;static unsigned calls;
static const unsigned char expected[824]={127,69,76,70,2,1,1,0,0,0,0,0,0,0,0,0,1,0,62,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,184,1,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,64,0,6,0,4,0,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64,65,66,67,68,69,70,71,72,73,74,75,76,77,78,79,80,81,82,83,84,85,86,87,88,89,90,91,92,93,94,95,96,97,98,99,100,101,102,103,104,105,106,107,108,109,110,111,112,113,114,115,116,117,118,119,120,121,122,123,124,125,126,127,128,129,130,131,132,133,134,135,136,137,138,139,140,141,142,143,144,145,146,147,148,149,150,151,152,153,154,155,156,157,158,159,160,161,162,163,164,165,166,167,168,169,170,171,172,173,174,175,176,177,178,179,180,181,182,183,184,185,186,187,188,189,190,191,192,193,194,195,196,197,198,199,200,201,202,203,204,205,206,207,208,209,210,211,212,213,214,215,216,217,218,219,220,221,222,223,224,225,226,227,228,229,230,231,232,233,234,235,236,237,238,239,240,241,242,243,244,245,246,247,248,249,250,251,252,253,254,255,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,17,0,1,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,95,95,111,114,100,105,110,97,114,121,95,114,111,100,97,116,97,0,0,46,114,111,100,97,116,97,0,46,115,121,109,116,97,98,0,46,115,116,114,116,97,98,0,46,115,104,115,116,114,116,97,98,0,46,110,111,116,101,46,71,78,85,45,115,116,97,99,107,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,9,0,0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,64,1,0,0,0,0,0,0,48,0,0,0,0,0,0,0,3,0,0,0,1,0,0,0,8,0,0,0,0,0,0,0,24,0,0,0,0,0,0,0,17,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,112,1,0,0,0,0,0,0,19,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,25,0,0,0,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,131,1,0,0,0,0,0,0,51,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,35,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,182,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *out=output+(side?4096-824:0);const unsigned char *in=input+(side?4096-256:0);
  if(mprotect(output,4096,PROT_READ|PROT_WRITE))return(void*)2;memset(out,0xa5,824);
  unsigned char wanted[824];unsigned lens[]={0,1,7,8,127,128,255,256};
  for(unsigned j=0;j<sizeof(lens)/sizeof(lens[0]);j++){
   unsigned n=lens[j];in=input+(side?4096-n:0);
   memcpy(wanted,expected,824);memset(wanted+64,0,256);
   if(n)memcpy(wanted+64,in,n);
   wanted[360]=(unsigned char)n;wanted[361]=(unsigned char)(n>>8);
   wanted[536]=(unsigned char)n;wanted[537]=(unsigned char)(n>>8);
   memset(out,0xa5,824);
   if(native_hia_neutral_rodata_bounded_v1(n?in:NULL,n,out,824)!=824||memcmp(out,wanted,824))return(void*)3;calls++;
  }
  memset(out,0xa5,824);if(mprotect(output,4096,PROT_READ))return(void*)4;
  if(native_hia_neutral_rodata_bounded_v1(NULL,257,out,824)!=UINT64_C(0x8000000000000000))return(void*)5;calls++;
  if(native_hia_neutral_rodata_bounded_v1(NULL,0,out,823)!=UINT64_C(0x8000000000000000))return(void*)6;calls++;
  for(unsigned i=0;i<824;i++)if(out[i]!=0xa5)return(void*)7;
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
 for(unsigned i=0;i<4096;i++)input[i]=(unsigned char)(i%256);if(mprotect(input,page,PROT_READ))return 6;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 7;
 void *address;size_t size;if(pthread_attr_getstack(&attr,&address,&size)||address!=stack_base||size!=16384)return 8;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 9;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 10;}
 if(calls!=20||!fault(region)||!fault(region+page+16384)||!fault(in)||!fault(in+2*page)||!fault(input)||!fault(out)||!fault(out+2*page)||!fault(output))return 11;
 if(munmap(region,16384+2*page)||munmap(in,3*page)||munmap(out,3*page))return 12;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":20,\"guard_faults\":8}");return 0;
}
