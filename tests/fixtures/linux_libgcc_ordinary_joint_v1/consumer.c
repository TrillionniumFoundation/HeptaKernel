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
extern uint64_t native_linux_libgcc_cmpdi2_v1(int64_t,int64_t);
extern uint64_t native_linux_libgcc_ashldi3_v1(uint64_t,uint64_t);
extern uint64_t native_linux_libgcc_lshrdi3_v1(uint64_t,uint64_t);
extern int64_t native_linux_libgcc_ashrdi3_v1(int64_t,int64_t);
extern bool native_linux_libgcc_shift_count_valid_v1(int64_t);
extern uint64_t native_linux_libgcc_muldi3_v1(uint64_t,uint64_t);
extern int32_t native_linux_libgcc_ctzsi2_v1(int32_t);
extern int32_t native_linux_libgcc_clzsi2_v1(int32_t);
extern int32_t native_linux_libgcc_clzdi2_v1(uint64_t);
extern int32_t native_linux_libgcc_ctzdi2_v1(uint64_t);
extern uint64_t native_linux_libgcc_clz_tab_byte_value_v1(uint64_t);
extern uint64_t native_linux_fls32_v1(uint64_t);
extern uint64_t native_linux_fls64_v1(uint64_t);
extern uint64_t native_linux_ffs32_v1(uint64_t);
extern uint64_t native_linux_fls64_nonzero_v1(uint64_t);
extern uint64_t native_linux_ffs64_nonzero_v1(uint64_t);
static unsigned char *stack_base;
static unsigned calls;
static const uint64_t values[]={0,1,0xffffffffULL,0x100000000ULL,0x7fffffffffffffffULL,0x8000000000000000ULL,0x8000000000000001ULL,0xffffffffffffffffULL};
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[RESERVE];for(size_t i=0;i<RESERVE;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[RESERVE-1]>=(uintptr_t)stack_base+STACK_BYTES)return (void*)1;
 for(unsigned i=0;i<sizeof(values)/sizeof(values[0]);i++){
  uint64_t a=values[i],b=values[(i+3)%8],sh=i*9;
  int64_t sa=(int64_t)a,sb=(int64_t)b;
  uint32_t lo=(uint32_t)a;int cl32=lo?__builtin_clz(lo):32,ct32=lo?__builtin_ctz(lo):-22;
  int cl64=a?__builtin_clzll(a):64,ct64=a?__builtin_ctzll(a):-22;
  uint64_t tab=lo&255;uint64_t tw=tab?32-__builtin_clz((unsigned)tab):0;
  uint64_t bad=UINT64_MAX-21;
  if(native_linux_libgcc_ucmpdi2_v1(a,b)!=(a<b?0:a>b?2:1))return(void*)2;calls++;
  if(native_linux_libgcc_cmpdi2_v1(sa,sb)!=(sa<sb?0:sa>sb?2:1))return(void*)3;calls++;
  if(native_linux_libgcc_ashldi3_v1(a,sh)!=(a<<sh))return(void*)4;calls++;
  if(native_linux_libgcc_lshrdi3_v1(a,sh)!=(a>>sh))return(void*)5;calls++;
  if(native_linux_libgcc_ashrdi3_v1(sa,(int64_t)sh)!=(sa>>sh))return(void*)6;calls++;
  if(!native_linux_libgcc_shift_count_valid_v1((int64_t)sh))return(void*)7;calls++;
  if(native_linux_libgcc_muldi3_v1(a,b)!=a*b)return(void*)8;calls++;
  if(native_linux_libgcc_clzsi2_v1((int32_t)lo)!=cl32)return(void*)9;calls++;
  if(native_linux_libgcc_ctzsi2_v1((int32_t)lo)!=ct32)return(void*)10;calls++;
  if(native_linux_libgcc_clzdi2_v1(a)!=cl64)return(void*)11;calls++;
  if(native_linux_libgcc_ctzdi2_v1(a)!=ct64)return(void*)12;calls++;
  if(native_linux_libgcc_clz_tab_byte_value_v1(tab)!=tw)return(void*)13;calls++;
  if(native_linux_fls32_v1(a)!=(uint64_t)(32-cl32))return(void*)14;calls++;
  if(native_linux_fls64_v1(a)!=(uint64_t)(64-cl64))return(void*)15;calls++;
  if(native_linux_ffs32_v1(a)!=(uint64_t)(lo?ct32+1:0))return(void*)16;calls++;
  if(native_linux_fls64_nonzero_v1(a)!=(a?(uint64_t)(63-cl64):bad))return(void*)17;calls++;
  if(native_linux_ffs64_nonzero_v1(a)!=(a?(uint64_t)ct64:bad))return(void*)18;calls++;
 }
 if(native_linux_libgcc_shift_count_valid_v1(-1)||native_linux_libgcc_shift_count_valid_v1(64))return(void*)19;calls+=2;
 if(native_linux_libgcc_clz_tab_byte_value_v1(256)!=UINT64_MAX-21)return(void*)20;calls++;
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
 pthread_attr_destroy(&attr);if(ret||calls!=139||!guard_fault(region)||!guard_fault(region+page+STACK_BYTES))return 9;
 if(munmap(region,STACK_BYTES+2*page))return 10;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":139,\"guard_faults\":2}\n");return 0;
}
