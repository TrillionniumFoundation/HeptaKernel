#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <assert.h>
typedef uint64_t(*fn)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
static uint64_t rows[97000][6];
int main(int argc,char**argv){assert(argc==3);void*h=dlopen(argv[1],RTLD_LOCAL|RTLD_NOW);assert(h);fn f=(fn)dlsym(h,argv[2]);assert(f);size_t n=fread(rows,sizeof(rows[0]),97000,stdin);assert(n&&n<97000&&feof(stdin));for(size_t i=0;i<n;i++)assert(f(rows[i][0],rows[i][1],rows[i][2],rows[i][3],rows[i][4])==rows[i][5]);uint64_t sum=0;struct timespec a,b;clock_gettime(CLOCK_MONOTONIC_RAW,&a);for(int r=0;r<8;r++)for(size_t i=0;i<n;i++)sum+=f(rows[i][0],rows[i][1],rows[i][2],rows[i][3],rows[i][4]);clock_gettime(CLOCK_MONOTONIC_RAW,&b);printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));}
