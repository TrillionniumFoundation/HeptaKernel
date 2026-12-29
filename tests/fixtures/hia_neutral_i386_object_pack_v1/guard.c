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
extern uint64_t native_hia_neutral_i386_object_pack_v1(const void*,uint64_t,const void*,uint64_t,void*,uint64_t);
extern const unsigned char i_start[],i_end[],r_start[],r_end[],o_start[],o_end[];
__asm__(".section .rodata\n.global i_start\n.global i_end\ni_start:\n.incbin \"input.bin\"\ni_end:\n.global r_start\n.global r_end\nr_start:\n.incbin \"ref.bin\"\nr_end:\n.global o_start\n.global o_end\no_start:\n.incbin \"out.bin\"\no_end:\n.previous\n");
static unsigned char *stack_base,*input,*ref,*output;static unsigned calls;
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *in=input+(side?4096-2288:0),*r=ref+(side?4096-2288:0),*out=output+(side?4096-408:0);
  if(mprotect(input,4096,PROT_READ|PROT_WRITE)||mprotect(ref,4096,PROT_READ|PROT_WRITE)||mprotect(output,4096,PROT_READ|PROT_WRITE))return(void*)2;
  memcpy(in,i_start,2288);memcpy(r,r_start,2288);memset(out,0xa5,408);if(mprotect(input,4096,PROT_READ)||mprotect(ref,4096,PROT_READ))return(void*)3;
  if(native_hia_neutral_i386_object_pack_v1(in,2288,r,2288,out,408)!=408||memcmp(out,o_start,408))return(void*)4;calls++;
  memset(out,0xa5,408);if(mprotect(output,4096,PROT_READ))return(void*)5;
  if(native_hia_neutral_i386_object_pack_v1(NULL,2287,NULL,2288,out,408)!=(UINT64_C(1)<<63))return(void*)6;calls++;
  if(native_hia_neutral_i386_object_pack_v1(NULL,2288,NULL,2287,out,408)!=(UINT64_C(1)<<63))return(void*)6;calls++;
  if(native_hia_neutral_i386_object_pack_v1(NULL,2288,NULL,2288,out,407)!=(UINT64_C(1)<<63))return(void*)6;calls++;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return(void*)7;in[2287]^=1;if(mprotect(input,4096,PROT_READ))return(void*)7;
  if(native_hia_neutral_i386_object_pack_v1(in,2288,r,2288,out,408)!=(UINT64_C(1)<<63))return(void*)7;calls++;
  for(unsigned j=0;j<408;j++)if(out[j]!=0xa5)return(void*)8;
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)9;return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096||i_end-i_start!=2288||r_end-r_start!=2288||o_end-o_start!=408)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*a=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*b=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*c=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||a==MAP_FAILED||b==MAP_FAILED||c==MAP_FAILED)return 3;stack_base=st+4096;input=a+4096;ref=b+4096;output=c+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,4096,PROT_READ|PROT_WRITE)||mprotect(ref,4096,PROT_READ|PROT_WRITE)||mprotect(output,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=10||!fault(st)||!fault(st+20480)||!fault(a)||!fault(a+8192)||!fault(input)||!fault(b)||!fault(b+8192)||!fault(ref)||!fault(c)||!fault(c+8192)||!fault(output))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":10,\"guard_faults\":11}");return 0;
}
