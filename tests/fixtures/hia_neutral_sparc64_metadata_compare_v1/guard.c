#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include "shape_bytes.h"
extern uint64_t native_hia_neutral_sparc64_metadata_compare_v1(uint64_t,const void*,uint64_t);
static unsigned char *stack_base,*input;static unsigned calls;
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(unsigned i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 for(unsigned mode=0;mode<2;mode++)for(unsigned side=0;side<2;side++){
  unsigned n=mode?752:632, off=mode?304:248, tn=mode?448:384;
  unsigned char *p=input+(side?4096-n:0);
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return (void*)2;
  memset(p,0,n);memcpy(p,mode?header1:header0,64);memcpy(p+off,mode?table1:table0,tn);
  if(mprotect(input,4096,PROT_READ))return (void*)3;
  if(native_hia_neutral_sparc64_metadata_compare_v1(mode,p,n)!=0)return (void*)4;calls++;
  if(mprotect(input,4096,PROT_READ|PROT_WRITE))return (void*)5;p[0]^=1;
  if(mprotect(input,4096,PROT_READ))return (void*)6;
  if(native_hia_neutral_sparc64_metadata_compare_v1(mode,p,n)!=1)return (void*)7;calls++;
  if(native_hia_neutral_sparc64_metadata_compare_v1(mode,input-4096,n-1)!=2)return (void*)8;calls++;
  if(native_hia_neutral_sparc64_metadata_compare_v1(2,input-4096,n)!=2)return (void*)9;calls++;
 }
 for(unsigned i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)10;
 return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit lim={0,0};if(setrlimit(RLIMIT_CORE,&lim))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),
  *in=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED||in==MAP_FAILED)return 4;stack_base=region+page;input=in+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(input,page,PROT_READ|PROT_WRITE))return 5;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 7;
 void *addr;size_t size;if(pthread_attr_getstack(&attr,&addr,&size)||addr!=stack_base||size!=16384)return 8;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 9;pthread_attr_destroy(&attr);
 if(rc||calls!=16)return 10;
 if(!fault(region)||!fault(region+page+16384)||!fault(in)||!fault(in+2*page)||!fault(input))return 11;
 if(munmap(region,16384+2*page)||munmap(in,3*page))return 12;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":16,\"guard_faults\":5}");return 0;
}
