#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <assert.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <unistd.h>
#include <signal.h>
#include <string.h>
typedef uint64_t (*fn64)(uint64_t,uint64_t);
typedef uint32_t (*fn32)(uint32_t,uint32_t);
static fn64 f64;static fn32 f32;static int typed;
static uint64_t rows[40000][3];static size_t n;
static uint64_t sum;static unsigned wrong;static unsigned char *stack;
static uint64_t call(uint64_t a,uint64_t b){return typed?f32((uint32_t)a,(uint32_t)b):f64(a,b);}
static void *worker(void *unused){
 volatile unsigned char reserve[4096];
 for(int i=0;i<4096;i++)reserve[i]=i%251;
 assert((uintptr_t)&reserve[0]>=(uintptr_t)stack&&(uintptr_t)&reserve[4095]<(uintptr_t)stack+16384);
 for(size_t i=0;i<n;i++)wrong+=call(rows[i][0],rows[i][1])!=rows[i][2];
 for(int i=0;i<4096;i++)assert(reserve[i]==i%251);return NULL;
}
static void fault(unsigned char*p){pid_t c=fork();assert(c>=0);if(!c){*(volatile unsigned char*)p=1;_exit(1);}int s;assert(waitpid(c,&s,0)==c&&WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV);}
int main(int argc,char**argv){
 assert(argc==5);void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);void *sym=dlsym(h,argv[2]);assert(sym);typed=atoi(argv[3]);if(typed)f32=(fn32)sym;else f64=(fn64)sym;
 n=fread(rows,sizeof(rows[0]),40000,stdin);assert(n&&n<40000&&feof(stdin));
 if(!strcmp(argv[4],"guard")){
 struct rlimit r={0,0};assert(!setrlimit(RLIMIT_CORE,&r));assert(sysconf(_SC_PAGESIZE)==4096);
 unsigned char *m=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(m!=MAP_FAILED);stack=m+4096;assert(!mprotect(stack,16384,PROT_READ|PROT_WRITE));fault(m);fault(m+20480);
 pthread_t t;pthread_attr_t a;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,stack,16384)&&!pthread_create(&t,&a,worker,NULL)&&!pthread_join(t,NULL));printf("%zu %u\n",n,wrong);return wrong?1:0;
 }
 for(size_t i=0;i<n;i++)assert(call(rows[i][0],rows[i][1])==rows[i][2]);
 struct timespec a,b;clock_gettime(CLOCK_MONOTONIC,&a);
 for(int r=0;r<16;r++)for(size_t i=0;i<n;i++)sum+=call(rows[i][0],rows[i][1]);
 clock_gettime(CLOCK_MONOTONIC,&b);
 printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));return 0;
}
