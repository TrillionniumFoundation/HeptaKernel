// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
extern uint64_t native_hia_neutral_i386_scalar_object_v1(uint64_t,uint64_t,void*,uint64_t);
extern const unsigned char a_start[],a_end[],b_start[],b_end[];
__asm__(".section .rodata\n.global a_start\n.global a_end\na_start:\n.incbin \"a.bin\"\na_end:\n.global b_start\n.global b_end\nb_start:\n.incbin \"b.bin\"\nb_end:\n.previous\n");
static unsigned char *stack_base,*output;static unsigned calls;
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *o=output+(side?4096-432:0);
  if(mprotect(output,4096,PROT_READ|PROT_WRITE))return(void*)2;memset(o,0xa5,432);
  if(native_hia_neutral_i386_scalar_object_v1(0,17,o,432)!=432||memcmp(o,a_start,432))return(void*)3;calls++;
  if(native_hia_neutral_i386_scalar_object_v1(1,0xffffffffULL,o,432)!=432||memcmp(o,b_start,432))return(void*)4;calls++;
  memset(o,0xa5,432);if(mprotect(output,4096,PROT_READ))return(void*)5;
  if(native_hia_neutral_i386_scalar_object_v1(2,0,o,432)!=(UINT64_C(1)<<63))return(void*)6;calls++;
  if(native_hia_neutral_i386_scalar_object_v1(0,UINT64_C(1)<<32,o,432)!=(UINT64_C(1)<<63))return(void*)7;calls++;
  if(native_hia_neutral_i386_scalar_object_v1(0,0,o,431)!=(UINT64_C(1)<<63))return(void*)8;calls++;
  for(unsigned i=0;i<432;i++)if(o[i]!=0xa5)return(void*)9;
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)10;return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096||a_end-a_start!=432||b_end-b_start!=432)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED)return 3;stack_base=st+4096;output=a+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(output,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=10||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(output))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":10,\"guard_faults\":5}");return 0;
}
