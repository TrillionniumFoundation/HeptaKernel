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
extern uint64_t native_linux_842_next_bits_supplied_v1(const void*,uint64_t,void*,uint64_t,uint64_t);
static unsigned char *stack_base,*scratch,*input;static unsigned calls;
static const struct {uint64_t meta,result;unsigned char output[8];} rows[]={
{UINT64_C(0x000001),UINT64_C(0x00000000000000b5),{165,165,165,165,165,165,165,165}},
{UINT64_C(0x010001),UINT64_C(0x0000000001010000),{0,0,0,0,0,0,0,0}},
{UINT64_C(0x010708),UINT64_C(0x00000000010700b5),{165,165,165,165,165,165,165,165}},
{UINT64_C(0x020708),UINT64_C(0x0000000001070100),{0,0,0,0,0,0,0,0}},
{UINT64_C(0x080040),UINT64_C(0x0000000000000800),{7,6,5,4,3,2,1,0}},
{UINT64_C(0x080740),UINT64_C(0x00000000010707b5),{165,165,165,165,165,165,165,165}},
{UINT64_C(0x070038),UINT64_C(0x0000000000000700),{6,5,4,3,2,1,0,0}},
{UINT64_C(0x050028),UINT64_C(0x0000000000000500),{4,3,2,1,0,0,0,0}},
{UINT64_C(0x020711),UINT64_C(0x00000000000002b5),{165,165,165,165,165,165,165,165}},
{UINT64_C(0x030711),UINT64_C(0x0000000000000300),{2,1,0,0,0,0,0,0}},
{UINT64_C(0x0803ff),UINT64_C(0x00000000080300ea),{165,165,165,165,165,165,165,165}}
};
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *out=scratch+(side?4096-8:0);const unsigned char *in=input+(side?4096-16:0);
  for(unsigned r=0;r<sizeof(rows)/sizeof(rows[0]);r++){
   memset(out,0xa5,8);
   if(native_linux_842_next_bits_supplied_v1(in,16,out,8,rows[r].meta)!=rows[r].result||memcmp(out,rows[r].output,8))return(void*)2;calls++;
  }
  memset(out,0xa5,8);if(native_linux_842_next_bits_supplied_v1(in,16,out,8,UINT64_C(8)<<16)!=UINT64_C(0x8000000000000000))return(void*)3;calls++;
  for(unsigned j=0;j<8;j++)if(out[j]!=0xa5)return(void*)4;
 }
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)5;
 return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void)
{
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 unsigned char *value=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 unsigned char *readmap=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED||value==MAP_FAILED||readmap==MAP_FAILED)return 4;
 stack_base=region+page;scratch=value+page;input=readmap+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(scratch,page,PROT_READ|PROT_WRITE)||mprotect(input,page,PROT_READ|PROT_WRITE))return 5;
 for(unsigned i=0;i<4096;i++)input[i]=(unsigned char)(i%16);if(mprotect(input,page,PROT_READ))return 6;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 6;
 void *address;size_t size;if(pthread_attr_getstack(&attr,&address,&size)||address!=stack_base||size!=16384)return 7;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 8;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
 if(calls!=24||!guard_fault(region)||!guard_fault(region+page+16384)||!guard_fault(value)||!guard_fault(value+2*page)||!guard_fault(readmap)||!guard_fault(readmap+2*page)||!guard_fault(input))return 10;
 if(munmap(region,16384+2*page)||munmap(value,3*page)||munmap(readmap,3*page))return 11;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":24,\"guard_faults\":7}");return 0;
}
