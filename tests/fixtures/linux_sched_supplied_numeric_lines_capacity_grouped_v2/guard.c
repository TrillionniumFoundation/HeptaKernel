// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous supplied numerical capacity only; no real system input. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
extern uint64_t native_linux_sched_supplied_numeric_lines_capacity_v1(const void*,size_t,void*,size_t);
struct row {uint64_t value[6];uint64_t want[2];uint64_t status;size_t il,ol;};
#include "rows.h"
static unsigned char *stack_base;static unsigned calls;
static void *worker(void *unused){
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned j=0;j<sizeof(rows)/sizeof(rows[0]);j++){
  const struct row*r=rows+j;unsigned char y[32];memset(y,0x91,32);
  if(native_linux_sched_supplied_numeric_lines_capacity_v1(r->value,r->il,y+8,r->ol)!=r->status)return(void*)2;calls++;
  if(r->status){for(unsigned k=0;k<32;k++)if(y[k]!=0x91)return(void*)3;}
  else{if(memcmp(y+8,r->want,16))return(void*)4;for(unsigned k=0;k<8;k++)if(y[k]!=0x91||y[k+24]!=0x91)return(void*)5;}
 }
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)6;return NULL;
}
static bool fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(region==MAP_FAILED)return 4;stack_base=region+page;if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 5;
 pthread_attr_t a;if(pthread_attr_init(&a)||pthread_attr_setguardsize(&a,0)||pthread_attr_setstack(&a,stack_base,16384))return 6;void *address;size_t actual;if(pthread_attr_getstack(&a,&address,&actual)!=0||address!=stack_base||actual!=16384)return 7;
 pthread_t t;void *rc;if(pthread_create(&t,&a,worker,NULL)||pthread_join(t,&rc))return 8;pthread_attr_destroy(&a);if(rc)return 9;
 if(!fault(region)||!fault(region+page+16384)||munmap(region,16384+2*page))return 10;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":%u,\"stack_guard_faults\":2}\n",calls);return 0;
}
