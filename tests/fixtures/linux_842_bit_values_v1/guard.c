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
extern uint64_t native_linux_842_add_bits_supplied_v1(void*,uint64_t,uint64_t,uint64_t);
static unsigned char *stack_base,*scratch;static unsigned calls;
static const struct {uint64_t data,meta,result;unsigned char initial[16],output[16];} rows[]={
{UINT64_C(0x0000000000000000),UINT64_C(0x000000),UINT64_C(0x0000000000000000),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{0,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{UINT64_C(0xfedcba9876543210),UINT64_C(0x080740),UINT64_C(0x00000000010707e4),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,253,185,117,48,236,168,100,105,114,123,132,141,150,159,168}},
{UINT64_C(0x123456789abcdef0),UINT64_C(0x050028),UINT64_C(0x0000000000000500),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{120,154,188,222,240,78,87,96,105,114,123,132,141,150,159,168}},
{UINT64_C(0x0000000012345678),UINT64_C(0x020711),UINT64_C(0x00000000000002e4),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{52,86,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{UINT64_C(0x0000000012345678),UINT64_C(0x030711),UINT64_C(0x0000000000000300),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{52,86,120,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{UINT64_C(0x0000000000001234),UINT64_C(0x010010),UINT64_C(0x00000000010000e4),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{UINT64_C(0xffffffffffffffff),UINT64_C(0x080040),UINT64_C(0x0000000000000800),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{255,255,255,255,255,255,255,255,105,114,123,132,141,150,159,168}},
{UINT64_C(0x0000000000000001),UINT64_C(0x0803ff),UINT64_C(0x00000000080300ea),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{UINT64_C(0x0000000000abcdef),UINT64_C(0x030017),UINT64_C(0x0000000001070200),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{87,155,222,60,69,78,87,96,105,114,123,132,141,150,159,168}},
{UINT64_C(0x0000123456789abc),UINT64_C(0x070038),UINT64_C(0x0000000000000700),{33,42,51,60,69,78,87,96,105,114,123,132,141,150,159,168},{0,18,52,86,120,154,188,96,105,114,123,132,141,150,159,168}}
};
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *out=scratch+(side?4096-16:0);
  for(unsigned r=0;r<sizeof(rows)/sizeof(rows[0]);r++){
   memcpy(out,rows[r].initial,16);
   if(native_linux_842_add_bits_supplied_v1(out,16,rows[r].data,rows[r].meta)!=rows[r].result||memcmp(out,rows[r].output,16))return(void*)2;calls++;
  }
  memset(out,0xa5,16);if(native_linux_842_add_bits_supplied_v1(out,16,0,UINT64_C(1)<<24)!=UINT64_C(0x8000000000000000))return(void*)3;calls++;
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
 if(calls!=22||!guard_fault(region)||!guard_fault(region+page+16384)||!guard_fault(value)||!guard_fault(value+2*page))return 10;
 if(munmap(region,16384+2*page)||munmap(value,3*page))return 11;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":22,\"guard_faults\":4}");return 0;
}
