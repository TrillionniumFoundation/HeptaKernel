#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <assert.h>
static uint64_t rows[110000][2];
typedef uint64_t(*f0)(uint64_t);typedef uint32_t(*f1)(uint32_t);typedef uint32_t(*f2)(uint64_t);
int main(int argc,char**argv){assert(argc==4);void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);void*f=dlsym(h,argv[2]);assert(f);int k=atoi(argv[3]);size_t n=fread(rows,sizeof(rows[0]),110000,stdin);assert(n&&n<110000&&feof(stdin));
 #define F(x) (k==0?((f0)f)(x):k==1?((f1)f)((uint32_t)(x)):((f2)f)(x))
 for(size_t i=0;i<n;i++)assert(F(rows[i][0])==rows[i][1]);
 struct timespec a,b;uint64_t sum=0;clock_gettime(CLOCK_MONOTONIC_RAW,&a);
 for(int r=0;r<8;r++)for(size_t i=0;i<n;i++)sum+=F(rows[i][0]);
 clock_gettime(CLOCK_MONOTONIC_RAW,&b);printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));return 0;}
