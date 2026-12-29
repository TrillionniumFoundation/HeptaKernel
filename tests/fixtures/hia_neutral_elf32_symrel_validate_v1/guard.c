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
#ifndef ENTRY
#define ENTRY native_hia_neutral_elf32_symrel_validate_v1
#endif
extern uint64_t ENTRY(const void*,uint64_t);
#define BAD (UINT64_C(1)<<63)
static unsigned char *stack_base,*input;static unsigned calls;
static void put(unsigned char *p,unsigned x){p[0]=x;p[1]=x>>8;p[2]=x>>16;p[3]=x>>24;}
static size_t make(unsigned char *a,unsigned mode){
 memset(a,0,1024);put(a,3);put(a+4,512);put(a+8,1);put(a+12,512);
 put(a+32,1);put(a+40,4);put(a+44,0x10012);
 put(a+48,1);put(a+60,0x10);
 memset(a+65,65,510);put(a+576,508);put(a+580,0x202);
 if(mode==1) a[575]=65; if(mode==2) a[580]=3;
 return 584;
}
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 unsigned char *ref=input+1024; /* separate from tested range; read-only after setup */
 for(unsigned side=0;side<2;side++)for(unsigned mode=0;mode<3;mode++){
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)2;
  size_t n=make(ref,mode);unsigned char *in=input+(side?4096-n:0);memcpy(in,ref,n);
  if(mprotect(input,4096,PROT_READ))return(void*)3;
  if(ENTRY(in,n)!=(mode?BAD:259)||memcmp(in,ref,n))return(void*)4;calls++;
 }
 if(ENTRY(NULL,15)!=BAD||ENTRY(NULL,2049)!=BAD)return(void*)5;calls+=2;
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)6;return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=8||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(input))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":8,\"guard_faults\":5}");return 0;
}
