#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <assert.h>
typedef uint64_t(*fn2)(uint64_t,uint64_t);
typedef uint64_t(*fn3)(uint64_t,uint64_t,uint64_t);
static uint64_t rows[329000][5];
int main(int argc,char**argv){assert(argc==4);void*h=dlopen(argv[1],RTLD_LOCAL|RTLD_NOW);assert(h);void*p=dlsym(h,argv[2]);assert(p);int diff=atoi(argv[3]);fn2 f2=(fn2)p;fn3 f3=(fn3)p;size_t n=fread(rows,sizeof(rows[0]),329000,stdin);assert(n&&n<329000&&feof(stdin));for(size_t i=0;i<n;i++)assert((diff?f3(rows[i][0],rows[i][1],rows[i][2]):f2(rows[i][0],rows[i][1]))==rows[i][3+diff]);uint64_t sum=0;struct timespec a,b;clock_gettime(CLOCK_MONOTONIC_RAW,&a);for(int r=0;r<8;r++)for(size_t i=0;i<n;i++)sum+=diff?f3(rows[i][0],rows[i][1],rows[i][2]):f2(rows[i][0],rows[i][1]);clock_gettime(CLOCK_MONOTONIC_RAW,&b);printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));}
