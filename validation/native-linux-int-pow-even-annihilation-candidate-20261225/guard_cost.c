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
typedef uint64_t (*fp)(uint64_t,uint32_t);
typedef uint64_t (*fb)(const void*,size_t,void*,size_t);
static fp f;static fb b;
static uint64_t rows[50000][3];static size_t n;
static uint64_t sum,mismatch,calls;
static unsigned char*stack;
static void *worker(void *unused){
 volatile unsigned char reserve[4096];
 for(int i=0;i<4096;i++)reserve[i]=i%251;
 assert((uintptr_t)&reserve[0]>=(uintptr_t)stack&&(uintptr_t)&reserve[4095]<(uintptr_t)stack+16384);
 for(size_t i=0;i<n;i++){
  uint64_t in[2]={rows[i][0],rows[i][1]},old[2];memcpy(old,in,16);
  unsigned char out[32];memset(out,0xd3,32);uint64_t result;size_t off=8+i%8;
  mismatch+=f(in[0],(uint32_t)in[1])!=rows[i][2];
  mismatch+=b(in,16,out+off,8)!=0;memcpy(&result,out+off,8);mismatch+=result!=rows[i][2]||memcmp(in,old,16);
  for(unsigned j=0;j<32;j++)if(j<off||j>=off+8)mismatch+=out[j]!=0xd3;calls+=2;
 }
 for(int i=0;i<4096;i++)assert(reserve[i]==i%251);return NULL;
}
static void fault(unsigned char*p){pid_t c=fork();assert(c>=0);if(!c){*(volatile unsigned char*)p=1;_exit(1);}int s;assert(waitpid(c,&s,0)==c&&WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV);}
int main(int argc,char**argv){
 assert(argc==4);void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);f=(fp)dlsym(h,argv[2]);assert(f);n=fread(rows,sizeof(rows[0]),50000,stdin);assert(n&&n<50000&&feof(stdin));
 if(!strcmp(argv[3],"guard")){
 b=(fb)dlsym(h,"native_linux_int_pow_v1");assert(b);
 struct rlimit r={0,0};assert(!setrlimit(RLIMIT_CORE,&r));assert(sysconf(_SC_PAGESIZE)==4096);
 unsigned char*m=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(m!=MAP_FAILED);stack=m+4096;assert(!mprotect(stack,16384,PROT_READ|PROT_WRITE));fault(m);fault(m+20480);
 pthread_t t;pthread_attr_t a;assert(!pthread_attr_init(&a)&&!pthread_attr_setguardsize(&a,0)&&!pthread_attr_setstack(&a,stack,16384)&&!pthread_create(&t,&a,worker,NULL)&&!pthread_join(t,NULL));printf("%llu %llu\n",(unsigned long long)calls,(unsigned long long)mismatch);return mismatch?1:0;
 }
 for(size_t i=0;i<n;i++)assert(f(rows[i][0],(uint32_t)rows[i][1])==rows[i][2]);
 struct timespec a,b;clock_gettime(CLOCK_MONOTONIC_RAW,&a);
 for(int r=0;r<32;r++)for(size_t i=0;i<n;i++)sum+=f(rows[i][0],(uint32_t)rows[i][1]);
 clock_gettime(CLOCK_MONOTONIC_RAW,&b);
 printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));return 0;
}
