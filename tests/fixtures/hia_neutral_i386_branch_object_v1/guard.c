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
#ifndef EMIT
#define EMIT native_hia_neutral_i386_branch_object_v1
#endif
extern uint64_t EMIT(const void*,uint64_t,void*,uint64_t);
extern const unsigned char empty_start[],empty_end[],full_start[],full_end[];
__asm__(".section .rodata\n.global empty_start\n.global empty_end\nempty_start:\n.incbin \"empty.bin\"\nempty_end:\n.global full_start\n.global full_end\nfull_start:\n.incbin \"full.bin\"\nfull_end:\n.previous\n");
static unsigned char *stack_base,*input,*output;static unsigned calls;
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *in=input+(side?4096-86:0),*out=output+(side?4096-520:0);
  if(mprotect(input,4096,PROT_READ|PROT_WRITE)||mprotect(output,4096,PROT_READ|PROT_WRITE))return(void*)2;
  unsigned char *shortin=input+(side?4096-6:0);memset(shortin,0,6);if(mprotect(input,4096,PROT_READ))return(void*)3;
  if(EMIT(shortin,6,out,520)!=520||memcmp(out,empty_start,520))return(void*)4;calls++;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)2;
  in[0]=in[1]=8;in[2]=0x78;in[3]=0x56;in[4]=0x34;in[5]=0x12;
  for(unsigned j=0;j<16;j++){in[6+5*j]=j%5;uint32_t v=0x01020304U*(j+1);for(unsigned i=0;i<4;i++)in[6+5*j+i+1]=(unsigned char)(v>>(8*i));}
  if(mprotect(input,4096,PROT_READ))return(void*)3;
  if(EMIT(in,86,out,520)!=520||memcmp(out,full_start,520))return(void*)4;calls++;
  memset(out,0xa5,520);if(mprotect(output,4096,PROT_READ))return(void*)5;
  if(EMIT(NULL,5,out,520)!=(UINT64_C(1)<<63))return(void*)6;calls++;
  if(EMIT(NULL,86,out,519)!=(UINT64_C(1)<<63))return(void*)6;calls++;
  if(EMIT(in,85,out,520)!=(UINT64_C(1)<<63))return(void*)6;calls++;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)7;in[81]=5;if(mprotect(input,4096,PROT_READ))return(void*)7;
  if(EMIT(in,86,out,520)!=(UINT64_C(1)<<63))return(void*)8;calls++;
  for(unsigned j=0;j<520;j++)if(out[j]!=0xa5)return(void*)9;
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)10;return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096||empty_end-empty_start!=520||full_end-full_start!=520)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED||b==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;output=b+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE)||mprotect(output,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=12||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(input)||!fault(b)||!fault(b+8192)||!fault(output))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":12,\"guard_faults\":8}");return 0;
}
