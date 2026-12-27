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
typedef bool (*pred)(uint64_t);typedef uint64_t (*next)(uint64_t);typedef uint64_t(*adapter)(const void*,size_t,void*,size_t);
static pred f;static next g;static adapter a;static uint64_t rows[80000][3];static size_t n;static unsigned char*stack;static uint64_t mismatch,calls;
static void*worker(void*unused){volatile unsigned char reserve[4096];for(int i=0;i<4096;i++)reserve[i]=i%251;
 assert((uintptr_t)&reserve[0]>=(uintptr_t)stack&&(uintptr_t)&reserve[4095]<(uintptr_t)stack+16384);
 for(size_t i=0;i<n;i++){uint64_t in[2]={rows[i][0],rows[i][1]},saved[2];memcpy(saved,in,16);
 unsigned char out[32];memset(out,0xd3,32);uint64_t r;size_t off=8+i%8;
 mismatch+=(in[0]?g(in[1]):f(in[1]))!=rows[i][2];mismatch+=a(in,16,out+off,8)!=0;memcpy(&r,out+off,8);mismatch+=r!=rows[i][2]||memcmp(in,saved,16);
 for(size_t j=0;j<32;j++)if(j<off||j>=off+8)mismatch+=out[j]!=0xd3;calls+=2;}
 for(int i=0;i<4096;i++)assert(reserve[i]==i%251);return NULL;}
static void fault(unsigned char*p){pid_t c=fork();assert(c>=0);if(!c){*(volatile unsigned char*)p=1;_exit(1);}int s;assert(waitpid(c,&s,0)==c&&WIFSIGNALED(s)&&WTERMSIG(s)==SIGSEGV);}
int main(int argc,char**argv){assert(argc==4);void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);f=(pred)dlsym(h,argv[2]);assert(f);n=fread(rows,sizeof(rows[0]),80000,stdin);assert(n&&n<80000&&feof(stdin));
 if(!strcmp(argv[3],"guard")){g=(next)dlsym(h,"native_linux_slow_next_prime_number_v1");a=(adapter)dlsym(h,"native_linux_slow_prime_values_v1");assert(g&&a);struct rlimit r={0,0};assert(!setrlimit(RLIMIT_CORE,&r));assert(sysconf(_SC_PAGESIZE)==4096);unsigned char*m=mmap(NULL,24576,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);assert(m!=MAP_FAILED);stack=m+4096;assert(!mprotect(stack,16384,PROT_READ|PROT_WRITE));fault(m);fault(m+20480);pthread_t t;pthread_attr_t attr;assert(!pthread_attr_init(&attr)&&!pthread_attr_setguardsize(&attr,0)&&!pthread_attr_setstack(&attr,stack,16384)&&!pthread_create(&t,&attr,worker,NULL)&&!pthread_join(t,NULL));printf("%llu %llu\n",(unsigned long long)calls,(unsigned long long)mismatch);return mismatch?1:0;}
 for(size_t i=0;i<n;i++){assert(!rows[i][0]&&f(rows[i][1])==rows[i][2]);}uint64_t sum=0;struct timespec a0,b0;clock_gettime(CLOCK_MONOTONIC_RAW,&a0);for(int r=0;r<8;r++)for(size_t i=0;i<n;i++)sum+=f(rows[i][1]);clock_gettime(CLOCK_MONOTONIC_RAW,&b0);printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b0.tv_sec-a0.tv_sec)*1000000000LL+b0.tv_nsec-a0.tv_nsec));return 0;}
