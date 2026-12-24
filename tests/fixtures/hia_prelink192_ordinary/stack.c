// SPDX-License-Identifier: GPL-2.0-only
/* Neutral metadata prelink only; actual fixed guarded user-space caller stack. */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
enum { STACK=131072, RESERVE=4096, OUTPUT=1600, WORK=131072 };
typedef uint32_t (*gate_fn)(const void *,uint64_t,void *,uint64_t,void *,uint64_t);
struct job {gate_fn fn;const unsigned char *input;size_t len;unsigned char *out,*ws;unsigned char *stack;uint32_t rc;};
static void *worker(void *raw) {
  struct job *j=raw;volatile unsigned char marker=0;
  assert((uintptr_t)&marker >=(uintptr_t)j->stack+RESERVE && (uintptr_t)&marker<(uintptr_t)j->stack+STACK);
  j->rc=j->fn(j->input,j->len,j->out,OUTPUT,j->ws,WORK);
  return NULL;
}
static void guard_probe(unsigned char *p) {
  pid_t id=fork();assert(id>=0);
  if (!id) {volatile unsigned char x=*p;(void)x;_exit(0);}
  int status;assert(waitpid(id,&status,0)==id && WIFSIGNALED(status) && WTERMSIG(status)==SIGSEGV);
}
static unsigned char *read_exact(const char *path,size_t n){
  FILE *f=fopen(path,"rb");assert(f);unsigned char *r=malloc(n);assert(r);
  assert(fread(r,1,n,f)==n&&fgetc(f)==EOF&&fclose(f)==0);return r;
}
int main(int argc,char **argv){
  assert(argc==6);struct rlimit z={0,0};assert(setrlimit(RLIMIT_CORE,&z)==0);
  void *lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);
  void *sym=dlsym(lib,"f0");assert(sym);gate_fn fn;memcpy(&fn,&sym,sizeof(fn));
  int fd=open(argv[2],O_RDONLY);assert(fd>=0);struct stat st;assert(fstat(fd,&st)==0&&st.st_size>0);
  size_t len=st.st_size;const unsigned char *input=mmap(NULL,len,PROT_READ,MAP_PRIVATE,fd,0);assert(input!=MAP_FAILED);assert(close(fd)==0);
  unsigned char *exp_out=read_exact(argv[3],OUTPUT),*exp_ws=read_exact(argv[4],WORK);
  unsigned char *out=malloc(OUTPUT),*ws=malloc(WORK);assert(out&&ws);memset(out,0xa5,OUTPUT);memset(ws,0x5a,WORK);
  size_t page=(size_t)sysconf(_SC_PAGESIZE);assert(page>0&&STACK%page==0);
  unsigned char *mapping=mmap(NULL,STACK+2*page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(mapping!=MAP_FAILED);
  unsigned char *stack=mapping+page;assert(mprotect(stack,STACK,PROT_READ|PROT_WRITE)==0);memset(stack,0x69,STACK);memset(stack,0x37,RESERVE);
  guard_probe(mapping);guard_probe(stack+STACK);
  struct job j={fn,input,len,out,ws,stack,UINT32_MAX};pthread_attr_t attr;assert(pthread_attr_init(&attr)==0);
  assert(pthread_attr_setguardsize(&attr,0)==0&&pthread_attr_setstack(&attr,stack,STACK)==0);
  pthread_t t;assert(pthread_create(&t,&attr,worker,&j)==0);assert(pthread_join(t,NULL)==0&&pthread_attr_destroy(&attr)==0);
  for(size_t i=0;i<RESERVE;i++)assert(stack[i]==0x37);
  assert(j.rc==(uint32_t)strtoul(argv[5],NULL,10));assert(memcmp(out,exp_out,OUTPUT)==0 && memcmp(ws,exp_ws,WORK)==0);
  printf("{\"status\":\"PASS\",\"actual_gate_calls\":1,\"actual_stack_bytes\":131072,\"caller_reserve_bytes_verified\":4096,\"actual_guard_faults\":2,\"observed_return_code\":%u,\"exact_output_workspace\":true,\"read_only_input\":true}\n",j.rc);
  assert(munmap((void *)input,len)==0&&munmap(mapping,STACK+2*page)==0);free(out);free(ws);free(exp_out);free(exp_ws);assert(dlclose(lib)==0);return 0;
}
