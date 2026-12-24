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
extern uint64_t native_hia_neutral_sparc64_dynamic_layout_v1(uint64_t,uint64_t,uint64_t,void*,uint64_t);
static unsigned char *stack_base,*output;static unsigned calls;
#define SIZE 512
static const unsigned char expected0[SIZE]={127,69,76,70,2,2,1,0,0,0,0,0,0,0,0,0,0,2,0,43,0,0,0,1,0,0,0,0,0,16,1,0,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,2,0,64,0,56,0,2,0,0,0,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,16,0,100,116,229,81,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,144,16,32,7,64,0,0,6,146,16,32,9,130,16,32,1,145,208,32,109,1,0,0,0,0,0,0,0,157,227,191,80,146,16,0,25,64,0,0,7,144,16,0,24,176,26,32,90,129,207,224,8,1,0,0,0,0,0,0,0,0,0,0,0,129,195,224,8,144,2,0,9,129,195,224,8,144,26,0,9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
static const unsigned char expected1[SIZE]={127,69,76,70,2,2,1,0,0,0,0,0,0,0,0,0,0,2,0,43,0,0,0,1,0,0,0,0,0,16,1,232,0,0,0,0,0,0,0,64,0,0,0,0,0,0,0,0,0,0,0,2,0,64,0,56,0,2,0,0,0,0,0,0,0,0,0,1,0,0,0,5,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,2,0,0,0,0,0,0,0,16,0,100,116,229,81,0,0,0,6,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,16,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,157,227,191,80,146,16,0,25,64,0,0,14,144,16,0,24,176,26,32,90,129,207,224,8,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,129,195,224,8,144,2,0,9,129,195,224,8,144,26,0,9,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,144,16,32,7,127,255,255,197,146,16,32,9,130,16,32,1,145,208,32,109,1,0,0,0};
static void *worker(void *unused){
 (void)unused; volatile unsigned char reserve[4096];for(unsigned i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 for(unsigned side=0;side<2;side++){
  unsigned char *out=output+(side?4096-SIZE:0);
  for(unsigned mode=0;mode<2;mode++){
   if(mprotect(output,4096,PROT_READ|PROT_WRITE))return (void*)2;
   memset(out,0xa5,SIZE);const unsigned char *expected=mode?expected1:expected0; uint64_t s=mode?488:256,c=mode?256:284,p=320;
   if(native_hia_neutral_sparc64_dynamic_layout_v1(s,c,p,out,SIZE)!=SIZE||memcmp(out,expected,SIZE))return (void*)3;calls++;
   memset(out,0xa5,SIZE);if(mprotect(output,4096,PROT_READ))return (void*)4;
   if(native_hia_neutral_sparc64_dynamic_layout_v1(s,s,p,out,SIZE)!=UINT64_C(0x8000000000000000))return (void*)5;calls++;
   if(native_hia_neutral_sparc64_dynamic_layout_v1(s,c,p,out,SIZE-1)!=UINT64_C(0x8000000000000000))return (void*)6;calls++;
   for(unsigned i=0;i<SIZE;i++)if(out[i]!=0xa5)return (void*)7;
  }
 }
 for(unsigned i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return (void*)8;
 return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit lim={0,0};if(setrlimit(RLIMIT_CORE,&lim))return 2;
 long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),
  *out=mmap(NULL,3*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED||out==MAP_FAILED)return 4;stack_base=region+page;output=out+page;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(output,page,PROT_READ|PROT_WRITE))return 5;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 7;
 void *addr;size_t size;if(pthread_attr_getstack(&attr,&addr,&size)||addr!=stack_base||size!=16384)return 8;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 9;pthread_attr_destroy(&attr);
 if(rc||calls!=12)return 10;
 if(!fault(region)||!fault(region+page+16384)||!fault(out)||!fault(out+2*page)||!fault(output))return 11;
 if(munmap(region,16384+2*page)||munmap(out,3*page))return 12;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":12,\"guard_faults\":5}");
 return 0;
}
