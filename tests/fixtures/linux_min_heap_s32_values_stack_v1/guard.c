// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous bounded numerical array test; no actual scheduler or kernel. */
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
#define DECL3(op) extern uint64_t native_linux_min_heap_s32_##op##_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t);extern uint64_t ref_##op(void*,uint64_t,uint64_t,uint64_t);
#define DECL4(op) extern uint64_t native_linux_min_heap_s32_##op##_values_v1(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);extern uint64_t ref_##op(void*,uint64_t,uint64_t,uint64_t,uint64_t);
DECL3(heapify) DECL3(pop) DECL4(push) DECL4(pop_push) DECL4(del)
#define BAD (UINT64_C(1)<<63)
static uint32_t src[4][8192],refvalues[4][5][8192],working[8192],tmp[8192];
static uint64_t expected[4][5];static unsigned char*stack_base;static unsigned calls;
static uint64_t reference(int op,void *d,uint64_t n,uint64_t cap,uint64_t mode){
 switch(op){case 0:return ref_heapify(d,n,cap,mode);case 1:return ref_pop(d,n,cap,mode);case 2:return ref_push(d,n,cap,mode,0x80000000U);case 3:return ref_pop_push(d,n,cap,mode,0x7fffffffU);default:return ref_del(d,n,cap,mode,n/2);}
}
static uint64_t value(int op,void *d,uint64_t n,uint64_t cap,uint64_t mode){
 switch(op){case 0:return native_linux_min_heap_s32_heapify_values_v1(d,cap*4,n,cap,mode);case 1:return native_linux_min_heap_s32_pop_values_v1(d,cap*4,n,cap,mode);case 2:return native_linux_min_heap_s32_push_values_v1(d,cap*4,n,cap,mode,0x80000000U);case 3:return native_linux_min_heap_s32_pop_push_values_v1(d,cap*4,n,cap,mode,0x7fffffffU);default:return native_linux_min_heap_s32_del_values_v1(d,cap*4,n,cap,mode,n/2);}
}
static void prepare(void){
 for(unsigned s=0;s<4;s++){
  uint64_t cap=s<2?64:8192,mode=s%2,n=cap;
  for(unsigned i=0;i<cap;i++)src[s][i]=(0x9e3779b9U*(i+1))^((i%13==0)?0x80000000U:0);
  memcpy(tmp,src[s],cap*4);
  for(int op=0;op<5;op++){n=reference(op,tmp,n,cap,mode);expected[s][op]=n;memcpy(refvalues[s][op],tmp,cap*4);}
 }
}
static void *worker(void* arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned s=0;s<4;s++){
  uint64_t cap=s<2?64:8192,mode=s%2,n=cap;
  memcpy(working,src[s],cap*4);
  for(int op=0;op<5;op++){n=value(op,working,n,cap,mode);calls++;if(n!=expected[s][op]||memcmp(working,refvalues[s][op],cap*4))return(void*)2;}
 }
 memcpy(tmp,working,sizeof(working));
 if(native_linux_min_heap_s32_heapify_values_v1(working,7,2,2,0)!=BAD||native_linux_min_heap_s32_heapify_values_v1(working,8,3,2,0)!=BAD||native_linux_min_heap_s32_push_values_v1(working,8,2,2,0,0)!=BAD||native_linux_min_heap_s32_pop_values_v1(working,8,0,2,0)!=BAD||native_linux_min_heap_s32_del_values_v1(working,8,2,2,0,2)!=BAD)return(void*)3;
 calls+=5;if(memcmp(tmp,working,sizeof(working)))return(void*)4;
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)5;
 return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 prepare();unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED)return 3;stack_base=st+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void*rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=25||!fault(st)||!fault(st+20480))return 6;
 puts("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":25,\"guard_faults\":2}");return 0;
}
