#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <assert.h>
typedef uint64_t(*fn4)(uint64_t,uint64_t,uint64_t,uint64_t);
typedef uint64_t(*fn3)(uint64_t,uint64_t,uint64_t);
static uint64_t rows[140000][10];
int main(int argc,char**argv){assert(argc==5);void*h=dlopen(argv[1],RTLD_LOCAL|RTLD_NOW);assert(h);void*p=dlsym(h,argv[2]);assert(p);int idx=atoi(argv[3]),shortfn=atoi(argv[4]);fn4 f=(fn4)p;fn3 g=(fn3)p;assert(idx>=0&&idx<6);
size_t n=fread(rows,sizeof(rows[0]),140000,stdin);assert(n&&n<140000&&feof(stdin));for(size_t i=0;i<n;i++){uint64_t z=shortfn?g(rows[i][0],rows[i][1],rows[i][2]):f(rows[i][0],rows[i][1],rows[i][2],rows[i][3]);assert(z==rows[i][4+idx]);}
uint64_t sum=0;struct timespec a,b;clock_gettime(CLOCK_MONOTONIC_RAW,&a);if(shortfn){for(int r=0;r<16;r++)for(size_t i=0;i<n;i++)sum+=g(rows[i][0],rows[i][1],rows[i][2]);}else{for(int r=0;r<16;r++)for(size_t i=0;i<n;i++)sum+=f(rows[i][0],rows[i][1],rows[i][2],rows[i][3]);}clock_gettime(CLOCK_MONOTONIC_RAW,&b);printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));}
