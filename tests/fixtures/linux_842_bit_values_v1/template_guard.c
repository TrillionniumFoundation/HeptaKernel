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
extern uint64_t native_linux_842_add_bits_at_supplied_v1(void*,uint64_t,uint64_t,uint64_t);
extern uint64_t native_linux_842_template_supplied_v1(const void*,uint64_t,void*,uint64_t,uint64_t);
static unsigned char *stack_base,*scratch;static unsigned calls;
static const unsigned char data[7]={1,2,3,4,5,6,7};
static const struct {unsigned mode;uint64_t meta,data,result;unsigned char initial[16],output[16];} rows[]={
{0,UINT64_C(0x08000000),UINT64_C(0x0000000000000000),UINT64_C(0x00000000080000ea),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{0,UINT64_C(0x08000100),UINT64_C(0x0000000000000000),UINT64_C(0x0000000007030100),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{216,0,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{0,UINT64_C(0x08074000),UINT64_C(0x0000000000000000),UINT64_C(0x0000000006020200),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,191,192,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{0,UINT64_C(0x00004000),UINT64_C(0x0000000000000000),UINT64_C(0x00000000000000e4),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{0,UINT64_C(0x08000701),UINT64_C(0x0000000000000000),UINT64_C(0x0000000000000800),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{239,1,2,3,4,5,6,7,105,114,123,132,141,150,159,168}},
{0,UINT64_C(0x08070701),UINT64_C(0x0000000000000000),UINT64_C(0x00000000010707e4),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,222,2,4,6,8,10,12,105,114,123,132,141,150,159,168}},
{0,UINT64_C(0x08000801),UINT64_C(0x0000000000000000),UINT64_C(0x00000000080000ea),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{0,UINT64_C(0x01040002),UINT64_C(0x0000000000000000),UINT64_C(0x00000000010400e4),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{0,UINT64_C(0x02040003),UINT64_C(0x0000000000000000),UINT64_C(0x0000000001010100),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{47,0,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{1,UINT64_C(0x08080340),UINT64_C(0xfedcba9876543210),UINT64_C(0x0000000001030fe4),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,42,51,60,69,78,87,96,127,219,151,83,14,202,134,64}},
{1,UINT64_C(0x03030017),UINT64_C(0x0000000000abcdef),UINT64_C(0x0000000001070500),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,42,51,87,155,222,87,96,105,114,123,132,141,150,159,168}}
};
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *out=scratch+(side?4096-16:0);
  for(unsigned r=0;r<sizeof(rows)/sizeof(rows[0]);r++){
   memcpy(out,rows[r].initial,16);
   uint64_t result=rows[r].mode?native_linux_842_add_bits_at_supplied_v1(out,16,rows[r].data,rows[r].meta):native_linux_842_template_supplied_v1(data,7,out,16,rows[r].meta);
   if(result!=rows[r].result||memcmp(out,rows[r].output,16))return(void*)2;calls++;
  }
  memset(out,0xa5,16);if(native_linux_842_template_supplied_v1(data,7,out,16,UINT64_C(1)<<32)!=UINT64_C(0x8000000000000000))return(void*)3;calls++;
  for(unsigned j=0;j<16;j++)if(out[j]!=0xa5)return(void*)4;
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
 if(region==MAP_FAILED||value==MAP_FAILED)return 4;
 stack_base=region+page;scratch=value+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(scratch,page,PROT_READ|PROT_WRITE))return 5;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 6;
 void *address;size_t size;if(pthread_attr_getstack(&attr,&address,&size)||address!=stack_base||size!=16384)return 7;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 8;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 9;}
 if(calls!=24||!guard_fault(region)||!guard_fault(region+page+16384)||!guard_fault(value)||!guard_fault(value+2*page))return 10;
 if(munmap(region,16384+2*page)||munmap(value,3*page))return 11;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":24,\"guard_faults\":4}");return 0;
}
