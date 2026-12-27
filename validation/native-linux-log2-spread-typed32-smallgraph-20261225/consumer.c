#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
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
static void*f;static int kind;static uint64_t rows[83000][2];static size_t n;static unsigned char*stack;static unsigned mismatch;
static uint64_t call(uint64_t x){
 switch(kind){
 case 0:return ((uint64_t(*)(uint64_t))f)(x);
 case 1:return ((uint32_t(*)(uint32_t))f)(x);
 case 2:return (uint64_t)(int64_t)((int32_t(*)(uint64_t))f)(x);
 case 3:return (uint64_t)(int64_t)((int32_t(*)(uint32_t))f)(x);
 case 4:return ((bool(*)(uint64_t))f)(x);
 default:return ((bool(*)(uint32_t))f)(x);
 }}
static void*worker(void*unused){volatile unsigned char reserve[4096];for(int i=0;i<4096;i++)reserve[i]=i%251;
 assert((uintptr_t)&reserve[0]>=(uintptr_t)stack&&(uintptr_t)&reserve[4095]<(uintptr_t)stack+16384);
 for(size_t i=0;i<n;i++)mismatch+=call(rows[i][0])!=rows[i][1];for(int i=0;i<4096;i++)assert(reserve[i]==i%251);return NULL;}
static void fault(unsigned char*p){pid_t c=fork();assert(c>=0);if(!c){*(volatile unsigned char*)p=1;_exit(1);}int s;assert(waitpid(c,&s,0)==c&&WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV);}
int main(int argc,char**argv){assert(argc==5);void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);f=dlsym(h,argv[2]);assert(f);kind=atoi(argv[3]);n=fread(rows,sizeof(rows[0]),83000,stdin);assert(n&&n<83000&&feof(stdin));
 if(!strcmp(argv[4],"guard")){struct rlimit r={0,0};assert(!setrlimit(RLIMIT_CORE,&r));assert(sysconf(_SC_PAGESIZE)==4096);unsigned char*m=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(m!=MAP_FAILED);stack=m+4096;assert(!mprotect(stack,16384,PROT_READ|PROT_WRITE));fault(m);fault(m+20480);pthread_t t;pthread_attr_t a;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,stack,16384)&&!pthread_create(&t,&a,worker,NULL)&&!pthread_join(t,NULL));printf("%zu %u\n",n,mismatch);return mismatch?1:0;}
 for(size_t i=0;i<n;i++)assert(call(rows[i][0])==rows[i][1]);uint64_t sum=0;struct timespec a,b;clock_gettime(CLOCK_MONOTONIC_RAW,&a);for(int r=0;r<128;r++)for(size_t i=0;i<n;i++)sum+=call(rows[i][0]);clock_gettime(CLOCK_MONOTONIC_RAW,&b);printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));return 0;}
