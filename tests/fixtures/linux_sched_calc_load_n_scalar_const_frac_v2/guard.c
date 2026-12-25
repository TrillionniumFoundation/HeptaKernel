// SPDX-License-Identifier: GPL-2.0-only
/* Ordinary supplied scalar numerical graph; no actual scheduler values or state. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
extern uint64_t native_linux_sched_calc_load_n_scalar_lp64_v1(uint64_t,uint64_t,uint64_t,uint32_t);
struct row {uint64_t l,e,a;uint32_t n;uint64_t want;};
#include "rows.h"
static unsigned char *stack_base;static unsigned calls;
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  struct row r=rows[j];if(native_linux_sched_calc_load_n_scalar_lp64_v1(r.l,r.e,r.a,r.n)!=r.want)return(void*)2;calls++;
 }
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)3;return NULL;
}
static bool fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(region==MAP_FAILED)return 4;stack_base=region+page;if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 5;
 pthread_attr_t a;if(pthread_attr_init(&a)||pthread_attr_setguardsize(&a,0)||pthread_attr_setstack(&a,stack_base,16384))return 6;void *address;size_t actual;if(pthread_attr_getstack(&a,&address,&actual)||address!=stack_base||actual!=16384)return 7;
 pthread_t t;void *rc;if(pthread_create(&t,&a,worker,NULL)||pthread_join(t,&rc))return 8;pthread_attr_destroy(&a);if(rc)return 9;
 if(!fault(region)||!fault(region+page+16384)||munmap(region,16384+2*page))return 10;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":%u,\"stack_guard_faults\":2}\n",calls);return 0;
}
