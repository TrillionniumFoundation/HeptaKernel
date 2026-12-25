// SPDX-License-Identifier: GPL-2.0-only
/* User-space anonymous numeric input/output, no actual files or system data. */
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
extern uint64_t native_linux_base64_encode_v1(void*,uint64_t,const void*,uint64_t,uint64_t,uint64_t);
extern int original_base64_encode(const uint8_t*,int,char*,bool,int);
static unsigned char *stack_base,*input,*output;
static unsigned char expected[87400];static uint64_t lengths[]={0,1,2,3,4,65534,65535,65536};static unsigned calls;
static void *worker(void*arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned j=0;j<sizeof(lengths)/sizeof(lengths[0]);j++)for(unsigned mode=0;mode<3;mode++)for(unsigned pad=0;pad<2;pad++){
  uint64_t n=lengths[j];uint64_t need=(n/3)*4+(n%3?(pad?4:n%3+1):0);
  unsigned char *in=input+65536-n,*out=output+90112-need;
  /* Exact expected output was prepared by ordinary C in this bounded host fixture. */
  int r=original_base64_encode(in,(int)n,(char*)expected,pad,mode);if(r!=(int)need)return(void*)2;
  if(native_linux_base64_encode_v1(out,need,in,n,pad,mode)!=need||memcmp(out,expected,need))return(void*)3;
  calls++;
 }
 if(native_linux_base64_encode_v1(output,3,input,3,1,0)!=(UINT64_C(1)<<63)||native_linux_base64_encode_v1(output,4,NULL,65537,0,0)!=(UINT64_C(1)<<63)||native_linux_base64_encode_v1(output,4,NULL,1,0,3)!=(UINT64_C(1)<<63))return(void*)4;
 calls+=3;
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)5;
 return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,73728,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(NULL,98304,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED||b==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;output=b+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,65536,PROT_READ|PROT_WRITE)||mprotect(output,90112,PROT_READ|PROT_WRITE))return 4;
 for(unsigned i=0;i<65536;i++)input[i]=(unsigned char)(i*53+9);
 if(mprotect(input,65536,PROT_READ))return 4;
 pthread_attr_t attr;pthread_t t;void*rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=51||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+69632)||!fault(input)||!fault(b)||!fault(b+94208))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":51,\"guard_faults\":7}");return 0;
}
