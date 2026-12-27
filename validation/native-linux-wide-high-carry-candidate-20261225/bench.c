#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <assert.h>
typedef uint64_t(*fn3)(uint64_t,uint64_t,uint64_t);
typedef uint64_t(*fnshift)(uint64_t,uint64_t,uint32_t);
static uint64_t rows[116000][5];
int main(int argc,char**argv){assert(argc==4);void*h=dlopen(argv[1],RTLD_LOCAL|RTLD_NOW);assert(h);void*p=dlsym(h,argv[2]);assert(p);int high=atoi(argv[3]);fn3 f3=(fn3)p;fnshift fs=(fnshift)p;size_t n=fread(rows,sizeof(rows[0]),116000,stdin);assert(n&&n<116000&&feof(stdin));for(size_t i=0;i<n;i++)assert((high?f3(rows[i][0],rows[i][1],rows[i][2]):fs(rows[i][0],rows[i][1],rows[i][3]))==rows[i][4]);uint64_t sum=0;struct timespec a,b;clock_gettime(CLOCK_MONOTONIC_RAW,&a);for(int r=0;r<8;r++)for(size_t i=0;i<n;i++)sum+=high?f3(rows[i][0],rows[i][1],rows[i][2]):fs(rows[i][0],rows[i][1],rows[i][3]);clock_gettime(CLOCK_MONOTONIC_RAW,&b);printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));}
