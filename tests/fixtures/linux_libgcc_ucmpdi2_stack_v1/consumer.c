/* Ordinary caller-owned scalar values only; guarded user stack, no actual kernel path. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#define STACK_BYTES 16384
#define RESERVE 4096
extern uint64_t native_linux_libgcc_ucmpdi2_v1(uint64_t,uint64_t);
static unsigned char *stack_base;
static unsigned calls;
static const uint64_t values[]={0,1,0xffffffffULL,0x100000000ULL,0x7fffffffffffffffULL,0x8000000000000000ULL,0x8000000000000001ULL,0xffffffffffffffffULL};
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[RESERVE];for(size_t i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[RESERVE-1]>=(uintptr_t)stack_base+STACK_BYTES)return (void*)1;
 for(unsigned i=0;i<sizeof(values)/sizeof(values[0]);i++)for(unsigned j=0;j<sizeof(values)/sizeof(values[0]);j++){
  uint64_t a=values[i],b=values[j],want=a<b?0:a>b?2:1;
  if(native_linux_libgcc_ucmpdi2_v1(a,b)!=want)return(void*)2;calls++;
 }
 for(size_t i=0;i<RESERVE;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)3;
 return NULL;
}
static bool guard_fault(unsigned char *p){pid_t child=fork();if(child<0)return false;if(child==0){*(volatile unsigned char*)p=1;_exit(0);}int status;if(waitpid(child,&status,0)!=child)return false;return WIFSIGNALED(status)&&WTERMSIG(status)==SIGSEGV;}
int main(void){
 struct rlimit lim={0,0};if(setrlimit(RLIMIT_CORE,&lim))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,STACK_BYTES+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(region==MAP_FAILED)return 4;
 stack_base=region+page;if(mprotect(stack_base,STACK_BYTES,PROT_READ|PROT_WRITE))return 5;
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,STACK_BYTES))return 6;
 void *addr;size_t n;if(pthread_attr_getstack(&attr,&addr,&n)||addr!=stack_base||n!=STACK_BYTES)return 7;
 pthread_t th;void *ret;if(pthread_create(&th,&attr,worker,NULL)||pthread_join(th,&ret))return 8;
 pthread_attr_destroy(&attr);if(ret||calls!=64||!guard_fault(region)||!guard_fault(region+page+STACK_BYTES))return 9;
 if(munmap(region,STACK_BYTES+2*page))return 10;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":64,\"guard_faults\":2}\n");return 0;
}
