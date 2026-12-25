// SPDX-License-Identifier: GPL-2.0-only
// Anonymous supplied byte views; no system data, files, or kernel benchmark.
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
extern uint64_t native_linux_base64_decode_v1(void*,uint64_t,const void*,uint64_t,uint64_t,uint64_t);
extern int original_base64_decode(const char*,int,uint8_t*,bool,int);
static unsigned char *stack_base,*input,*output;static unsigned char expected[196608];static unsigned calls;
static int check(const void*in,uint64_t n,uint64_t cap,uint64_t pad,unsigned mode){
 unsigned char*out=output+196608-cap;memset(out,0x91,cap);memset(expected,0x91,cap);
 int cr=original_base64_decode(in,(int)n,expected,pad!=0,mode);uint64_t want=cr<0?UINT64_MAX:(uint64_t)cr;
 uint64_t actual=native_linux_base64_decode_v1(out,cap,in,n,pad,mode);
 if(actual!=want||memcmp(expected,out,cap))return 0;calls++;return 1;
}
static void *worker(void*unused){(void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 static const uint64_t lengths[]={0,1,2,3,4,5,6,7,8,262140,262141,262142,262143,262144};
 for(unsigned i=0;i<sizeof(lengths)/sizeof(lengths[0]);i++)for(unsigned mode=0;mode<3;mode++)for(unsigned pad=0;pad<2;pad++){
  uint64_t n=lengths[i],cap=(n/4)*3+(n%4?2:0);if(!check(input+262144-n,n,cap,pad,mode))return(void*)2;
 }
 static const char*cases[]={"AA==","AB==","AAA=","AAB=","QUJD!!!!","QUJDAA==","QUJDAB==","QUJDAAA=","QUJDAAB=","QUJD=AAA","QUJD","/w==","_w==",",w==","+w==","-w==","A===","AA=A","QUJDAA"};
 for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);i++)for(unsigned mode=0;mode<3;mode++)for(unsigned pad=0;pad<2;pad++){
  uint64_t n=strlen(cases[i]);if(!check(cases[i],n,16,pad,mode))return(void*)3;
 }
 if(native_linux_base64_decode_v1(NULL,0,"QUJD!!!!",8,1,0)!=(UINT64_C(1)<<63)||native_linux_base64_decode_v1(NULL,0,NULL,262145,0,0)!=(UINT64_C(1)<<63)||native_linux_base64_decode_v1(NULL,0,NULL,4,1,3)!=(UINT64_C(1)<<63))return(void*)4;calls+=3;
 for(unsigned mode=0;mode<3;mode++)for(unsigned pad=0;pad<2;pad++){if(native_linux_base64_decode_v1(NULL,0,NULL,0,pad,mode)!=0)return(void*)5;calls++;}
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)6;
 return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char*st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,270336,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(NULL,204800,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED||b==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;output=b+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,262144,PROT_READ|PROT_WRITE)||mprotect(output,196608,PROT_READ|PROT_WRITE))return 4;
 memset(input,'A',262144);if(mprotect(input,262144,PROT_READ))return 4;
 pthread_attr_t attr;pthread_t t;void*rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc){fprintf(stderr,"guard worker result %p calls %u\n",rc,calls);return 5;}pthread_attr_destroy(&attr);
 if(calls!=207||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+266240)||!fault(input)||!fault(b)||!fault(b+200704))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":207,\"guard_faults\":7}");return 0;}
