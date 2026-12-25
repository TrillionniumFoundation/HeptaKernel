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
extern uint64_t native_linux_842_literal_data_supplied_v1(const void*,uint64_t,void*,uint64_t,void*,uint64_t);
static unsigned char *stack_base,*scratch,*input,*output;static unsigned calls;
static const struct {uint64_t meta,result;unsigned readonly;unsigned char out[8],work[8];} rows[]={
{UINT64_C(0x08080002),UINT64_C(0x0000060206000200),0,{0,1,165,165,165,165,165,165},{1,0,0,0,0,0,0,0}},
{UINT64_C(0x08080704),UINT64_C(0x0000040404070400),0,{0,129,1,130,165,165,165,165},{130,1,129,0,0,0,0,0}},
{UINT64_C(0x08080008),UINT64_C(0x0000000800000800),0,{0,1,2,3,4,5,6,7},{7,6,5,4,3,2,1,0}},
{UINT64_C(0x08080708),UINT64_C(0x00000800010707b5),1,{165,165,165,165,165,165,165,165},{8,7,8,8,0,0,0,0}},
{UINT64_C(0x08080003),UINT64_C(0x00000800050003ea),1,{165,165,165,165,165,165,165,165},{2,1,0,0,0,0,0,0}},
{UINT64_C(0x08080001),UINT64_C(0x00000800070001ea),1,{165,165,165,165,165,165,165,165},{0,0,0,0,0,0,0,0}},
{UINT64_C(0x01080002),UINT64_C(0x00000100080000e4),1,{165,165,165,165,165,165,165,165},{2,0,8,1,0,0,0,0}},
{UINT64_C(0x080800ff),UINT64_C(0x00000800080000e4),1,{165,165,165,165,165,165,165,165},{255,0,8,8,0,0,0,0}}
};
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *work=scratch+(side?4096-8:0),*out=output+(side?4096-8:0);const unsigned char *in=input+(side?4096-16:0);
  for(unsigned r=0;r<sizeof(rows)/sizeof(rows[0]);r++){
   if(mprotect(output,4096,PROT_READ|PROT_WRITE))return(void*)2;
   memset(out,0xa5,8);for(unsigned i=0;i<8;i++)work[i]=(unsigned char)(rows[r].meta>>(8*i));
   if(rows[r].readonly&&mprotect(output,4096,PROT_READ))return(void*)3;
   if(native_linux_842_literal_data_supplied_v1(in,16,out,8,work,8)!=rows[r].result||memcmp(out,rows[r].out,8)||memcmp(work,rows[r].work,8))return(void*)4;calls++;
  }
  if(mprotect(output,4096,PROT_READ|PROT_WRITE))return(void*)5;
  memset(out,0xa5,8);memset(work,0,8);work[2]=8;work[3]=8;
  if(mprotect(output,4096,PROT_READ))return(void*)6;
  if(native_linux_842_literal_data_supplied_v1(in,16,out,8,work,8)!=UINT64_C(0x8000000000000000))return(void*)7;calls++;
  for(unsigned j=0;j<8;j++)if(out[j]!=0xa5||work[j]!=(j==2||j==3?8:0))return(void*)8;
 }
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)9;
 return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void)
{
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 unsigned char *value=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 unsigned char *readmap=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 unsigned char *outmap=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED||value==MAP_FAILED||readmap==MAP_FAILED||outmap==MAP_FAILED)return 4;
 stack_base=region+page;scratch=value+page;input=readmap+page;output=outmap+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(scratch,page,PROT_READ|PROT_WRITE)||mprotect(input,page,PROT_READ|PROT_WRITE)||mprotect(output,page,PROT_READ|PROT_WRITE))return 5;
 for(unsigned i=0;i<4096;i++)input[i]=(unsigned char)(i%16);if(mprotect(input,page,PROT_READ))return 6;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 6;
 void *address;size_t size;if(pthread_attr_getstack(&attr,&address,&size)||address!=stack_base||size!=16384)return 7;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 8;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
 if(calls!=18||!guard_fault(region)||!guard_fault(region+page+16384)||!guard_fault(value)||!guard_fault(value+2*page)||!guard_fault(readmap)||!guard_fault(readmap+2*page)||!guard_fault(input)||!guard_fault(outmap)||!guard_fault(outmap+2*page)||!guard_fault(output))return 10;
 if(munmap(region,16384+2*page)||munmap(value,3*page)||munmap(readmap,3*page)||munmap(outmap,3*page))return 11;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":18,\"guard_faults\":10}");return 0;
}
