// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous scalar generated-program host stack guard; not a kernel execution. */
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
extern uint64_t probe(void);
#ifndef EXPECTED
#error EXPECTED required
#endif
static unsigned char *stack_base;
static void *worker(void *unused)
{
 (void)unused;volatile unsigned char reserve[4096];for(size_t i=0;i<sizeof(reserve);i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return (void*)1;
 if(probe()!=(uint64_t)EXPECTED)return(void*)2;
 for(size_t i=0;i<sizeof(reserve);i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)3;
 return NULL;
}
static bool guard_fault(unsigned char *p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(int argc,char **argv)
{
 (void)argv;struct rlimit limit={0,0};if(setrlimit(RLIMIT_CORE,&limit))return 2;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 3;
 unsigned char *region=mmap(NULL,16384+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(region==MAP_FAILED)return 4;stack_base=region+page;if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE))return 5;
 if(!guard_fault(region)||!guard_fault(region+page+16384))return 6;
 if(argc>1){puts("{\"actual_guard_fault_controls\":2}");return 0;}
 pthread_attr_t attr;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384))return 7;
 void *address;size_t size;if(pthread_attr_getstack(&attr,&address,&size)||address!=stack_base||size!=16384)return 8;
 pthread_t thread;void *rc;if(pthread_create(&thread,&attr,worker,NULL)||pthread_join(thread,&rc))return 9;pthread_attr_destroy(&attr);
 if(rc){fprintf(stderr,"worker check %lu\n",(unsigned long)(uintptr_t)rc);return 10;}
 if(munmap(region,16384+2*page))return 11;
 puts("{\"actual_calls\":1,\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"guard_faults\":2}");return 0;
}
