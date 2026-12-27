#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <assert.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
#include <signal.h>
static bool(*p)(uint32_t);static uint32_t(*q)(uint32_t);
static uint32_t rows[6192][3];static unsigned char*stack;static unsigned mismatch;
static void*worker(void*unused){volatile unsigned char reserve[4096];for(int i=0;i<4096;i++)reserve[i]=i%251;
 assert((uintptr_t)&reserve[0]>=(uintptr_t)stack&&(uintptr_t)&reserve[4095]<(uintptr_t)stack+16384);
 for(size_t i=0;i<6192;i++){mismatch+=p(rows[i][0])!=rows[i][1];mismatch+=q(rows[i][0])!=rows[i][2];}
 for(int i=0;i<4096;i++)assert(reserve[i]==i%251);return NULL;}
static void fault(unsigned char*x){pid_t c=fork();assert(c>=0);if(!c){*(volatile unsigned char*)x=1;_exit(1);}int s;assert(waitpid(c,&s,0)==c&&WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV);}
int main(int argc,char**argv){assert(argc==2);void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);p=(bool(*)(uint32_t))dlsym(h,"native_linux_slow_is_prime_number32_v1");q=(uint32_t(*)(uint32_t))dlsym(h,"native_linux_slow_next_prime_number32_v1");assert(p&&q);assert(fread(rows,sizeof(rows),1,stdin)==1);
 struct rlimit r={0,0};assert(!setrlimit(RLIMIT_CORE,&r));assert(sysconf(_SC_PAGESIZE)==4096);unsigned char*m=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(m!=MAP_FAILED);stack=m+4096;assert(!mprotect(stack,16384,PROT_READ|PROT_WRITE));fault(m);fault(m+20480);pthread_t t;pthread_attr_t a;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,stack,16384)&&!pthread_create(&t,&a,worker,NULL)&&!pthread_join(t,NULL));printf("12384 %u\n",mismatch);return mismatch?1:0;}
