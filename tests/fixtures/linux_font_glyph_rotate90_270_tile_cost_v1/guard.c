// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#ifndef ENTRY
#define ENTRY native_linux_font_glyph_rotate90_270_tile_supplied_v1
#endif
extern uint64_t ENTRY(const void*,uint64_t,void*,uint64_t,uint64_t);
static unsigned char *stack_base,*scratch,*input;static unsigned calls;
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof reserve;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 const unsigned dimensions[][2]={{0,7},{7,0},{1,1},{7,9},{9,7},{63,64},{64,64}};
 for(unsigned side=0;side<2;side++){
  for(unsigned j=0;j<7;j++)for(unsigned m=0;m<3;m+=2){
   unsigned w=dimensions[j][0],h=dimensions[j][1],ip=(w+7)/8,op=(h+7)/8,il=ip*h,ol=op*w;unsigned char expected[512]={0};
   const unsigned char*in=input+(side?4096-il:0);unsigned char*out=scratch+(side?4096-ol:0);
   for(unsigned y=0;y<h;y++)for(unsigned x=0;x<w;x++)if(in[y*ip+x/8]&(128>>(x%8))){
    unsigned ox=m==0?h-1-y:y,oy=m==0?x:w-1-x;expected[oy*op+ox/8]|=128>>(ox%8);
   }
   if(ol)memset(out,0xa5,ol);
   if(ENTRY(in,il,out,ol,w|(h<<8)|(m<<16))!=ol||(ol&&memcmp(out,expected,ol)))return(void*)2;calls++;
  }
  unsigned char*out=scratch+(side?4095:0);const unsigned char*in=input+(side?4095:0);
  for(unsigned m=1;m<4;m+=2){*out=0xa5;if(ENTRY(in,1,out,1,257|(m<<16))!=(UINT64_C(1)<<63)||*out!=0xa5)return(void*)3;calls++;}
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)4;return NULL;
}
static bool guard_fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*o=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*i=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||o==MAP_FAILED||i==MAP_FAILED)return 3;
 stack_base=st+4096;scratch=o+4096;input=i+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(scratch,4096,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE))return 4;
 memset(input,0xa5,4096);if(mprotect(input,4096,PROT_READ))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;
 if(calls!=32||!guard_fault(st)||!guard_fault(st+20480)||!guard_fault(o)||!guard_fault(o+8192)||!guard_fault(i)||!guard_fault(i+8192)||!guard_fault(input))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":32,\"guard_faults\":7}");return 0;
}
