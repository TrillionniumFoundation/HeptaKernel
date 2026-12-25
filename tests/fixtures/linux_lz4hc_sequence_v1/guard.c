// SPDX-License-Identifier: GPL-2.0-only
/* Actual guarded anonymous local scratch, no kernel compression state. */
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
extern uint64_t native_linux_lz4hc_sequence_supplied_v1(const void*,uint64_t,void*,uint64_t,uint64_t,uint64_t);
static unsigned char *stack_base,*input_base,*output_base;static unsigned calls;
static int same(const unsigned char *actual,const unsigned char *expected){for(unsigned i=0;i<2048;i++)if(actual[i]!=expected[i])return 0;return 1;}
static uint64_t pack(uint64_t a,uint64_t b){return a|(b<<32);}
static uint64_t meta(uint64_t d,uint64_t lim,uint64_t flag){return d|(lim<<16)|(flag<<32);}
static unsigned char want[2048];
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 for(unsigned side=0;side<2;side++){
  const unsigned char *in=input_base+(side?(4096-1032):0);unsigned char *out=output_base+(side?2048:0);
  memset(out,0xa5,2048);memset(want,0xa5,2048);
  if(native_linux_lz4hc_sequence_supplied_v1(in,1032,out,2048,pack(0,4),meta(1,8,1))!=257||!same(out,want))return(void*)2;calls++;
  want[0]=0;for(unsigned i=0;i<8;i++)want[1+i]=in[i];want[1]=1;want[2]=0;
  if(native_linux_lz4hc_sequence_supplied_v1(in,1032,out,2048,pack(0,4),meta(1,9,1))!=pack(0,0)+(UINT64_C(4)<<24)+(3<<8)||!same(out,want))return(void*)3;calls++;
  memset(out,0xa5,2048);
  if(native_linux_lz4hc_sequence_supplied_v1(in,1032,out,2048,pack(0,4096),meta(1,9,1))!=769||!same(out,want))return(void*)4;calls++;
  memset(out,0xa5,2048);memset(want,0xa5,2048);want[0]=255;want[1]=0;for(unsigned i=0;i<16;i++)want[2+i]=in[i];want[17]=1;want[18]=2;want[19]=0;
  if(native_linux_lz4hc_sequence_supplied_v1(in,1032,out,2048,pack(15,19),meta(513,0,0))!=(UINT64_C(19)<<24)+(20<<8)||!same(out,want))return(void*)5;calls++;
  memset(out,0xa5,2048);memset(want,0xa5,2048);
  if(native_linux_lz4hc_sequence_supplied_v1(in,1032,out,2048,pack(1025,4),meta(1,0,0))!=UINT64_C(0x8000000000000000)||!same(out,want))return(void*)6;calls++;
 }
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)7;
 return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void)
{
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 unsigned char *inregion=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 unsigned char *outregion=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED||inregion==MAP_FAILED||outregion==MAP_FAILED)return 4;
 stack_base=region+page;input_base=inregion+page;output_base=outregion+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input_base,page,PROT_READ|PROT_WRITE)||mprotect(output_base,page,PROT_READ|PROT_WRITE))return 5;
 for(unsigned i=0;i<4096;i++)input_base[i]=(unsigned char)(i%251);
 if(mprotect(input_base,page,PROT_READ))return 6;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 7;
 void *address;size_t size;if(pthread_attr_getstack(&attr,&address,&size)||address!=stack_base||size!=16384)return 8;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 9;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 10;}
 if(calls!=10||!guard_fault(region)||!guard_fault(region+page+16384)||!guard_fault(inregion)||!guard_fault(inregion+2*page)||!guard_fault(input_base)||!guard_fault(outregion)||!guard_fault(outregion+2*page))return 11;
 if(munmap(region,16384+2*page)||munmap(inregion,3*page)||munmap(outregion,3*page))return 12;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":10,\"guard_faults\":7}");return 0;
}
