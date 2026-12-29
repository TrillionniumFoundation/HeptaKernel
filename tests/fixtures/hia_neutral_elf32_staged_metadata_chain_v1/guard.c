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
typedef uint64_t (*predicate)(const void *,uint64_t);
struct fixture {const unsigned char *object,*packed;unsigned object_len,packed_len;uint64_t shape[3],sym[4];};
#include "fixtures.inc"
static unsigned char *stack_base,*object_page,*packed_page;
static unsigned calls;
static void *worker(void *arg){
 (void)arg;volatile unsigned char reserve[4096];for(unsigned i=0;i<4096;i++)reserve[i]=(unsigned char)(i%251);
 if((uintptr_t)&reserve[0]<(uintptr_t)stack_base||(uintptr_t)&reserve[4096]>(uintptr_t)stack_base+16384)return(void*)1;
 for(unsigned side=0;side<2;side++)for(unsigned j=0;j<NROWS;j++){
  const struct fixture *r=&rows[j];
  if(r->object_len>4096||r->packed_len>4096)return(void*)2;
  if(mprotect(object_page,4096,PROT_READ|PROT_WRITE)||mprotect(packed_page,4096,PROT_READ|PROT_WRITE))return(void*)3;
  unsigned char *o=object_page+(side?4096-r->object_len:0),*p=packed_page+(side?4096-r->packed_len:0);
  memcpy(o,r->object,r->object_len);memcpy(p,r->packed,r->packed_len);
  if(mprotect(object_page,4096,PROT_READ)||mprotect(packed_page,4096,PROT_READ))return(void*)4;
  for(unsigned i=0;i<3;i++){if(shape[i](o,r->object_len)!=r->shape[i])return(void*)5;calls++;}
  for(unsigned i=0;i<4;i++){if(sym[i](p,r->packed_len)!=r->sym[i])return(void*)6;calls++;}
  if(memcmp(o,r->object,r->object_len)||memcmp(p,r->packed,r->packed_len))return(void*)7;
 }
 for(unsigned i=0;i<4096;i++)if(reserve[i]!=(unsigned char)(i%251))return(void*)8;return NULL;
}
static bool fault(unsigned char*p){pid_t c=fork();if(c<0)return false;if(c==0){*(volatile unsigned char*)p=1;_exit(0);}int s;if(waitpid(c,&s,0)!=c)return false;return WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV;}
int main(void){
 struct rlimit l={0,0};if(setrlimit(RLIMIT_CORE,&l)||sysconf(_SC_PAGESIZE)!=4096)return 2;
 unsigned char *st=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*o=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0),*p=mmap(NULL,12288,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
 if(st==MAP_FAILED||o==MAP_FAILED||p==MAP_FAILED)return 3;stack_base=st+4096;object_page=o+4096;packed_page=p+4096;
 if(mprotect(stack_base,16384,PROT_READ|PROT_WRITE)||mprotect(object_page,4096,PROT_READ|PROT_WRITE)||mprotect(packed_page,4096,PROT_READ|PROT_WRITE))return 4;
 pthread_attr_t attr;pthread_t t;void *rc;if(pthread_attr_init(&attr)||pthread_attr_setguardsize(&attr,0)||pthread_attr_setstack(&attr,stack_base,16384)||pthread_create(&t,&attr,worker,NULL)||pthread_join(t,&rc)||rc)return 5;pthread_attr_destroy(&attr);
 if(calls!=14*NROWS||!fault(st)||!fault(st+20480)||!fault(o)||!fault(o+8192)||!fault(object_page)||!fault(p)||!fault(p+8192)||!fault(packed_page))return 6;
 printf("{\"status\":\"PASS\",\"stack_bytes\":16384,\"caller_reserve_bytes\":4096,\"actual_calls\":%u,\"guard_faults\":8}\n",calls);return 0;
}
