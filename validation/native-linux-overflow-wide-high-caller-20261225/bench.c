#define _GNU_SOURCE
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <assert.h>
typedef bool(*fn)(uint64_t,uint64_t);
typedef bool(*cfn)(uint64_t,uint64_t,uint64_t*);
typedef bool(*sfn)(int64_t,int64_t);
typedef bool(*scfn)(int64_t,int64_t,uint64_t*);
static uint64_t rows[100000][4];
int main(int argc,char**argv){
 assert(argc==5);void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);
 void *p=dlsym(h,argv[2]);assert(p);int c=atoi(argv[3]),sgn=atoi(argv[4]);fn f=(fn)p;cfn g=(cfn)p;sfn sf=(sfn)p;scfn sg=(scfn)p;
 size_t n=fread(rows,sizeof(rows[0]),100000,stdin);assert(n&&n<100000&&feof(stdin));
 uint64_t out=0,sum=0;
 for(size_t i=0;i<n;i++){bool v=sgn?(c?sg((int64_t)rows[i][1],(int64_t)rows[i][2],&out):sf((int64_t)rows[i][1],(int64_t)rows[i][2])):(c?g(rows[i][1],rows[i][2],&out):f(rows[i][1],rows[i][2]));assert(v==rows[i][3]);}
 struct timespec a,b;clock_gettime(CLOCK_MONOTONIC_RAW,&a);
 if(sgn&&c){for(int r=0;r<32;r++)for(size_t i=0;i<n;i++)sum+=sg((int64_t)rows[i][1],(int64_t)rows[i][2],&out);}
 else if(sgn){for(int r=0;r<32;r++)for(size_t i=0;i<n;i++)sum+=sf((int64_t)rows[i][1],(int64_t)rows[i][2]);}
 else if(c){for(int r=0;r<32;r++)for(size_t i=0;i<n;i++)sum+=g(rows[i][1],rows[i][2],&out);}
 else{for(int r=0;r<32;r++)for(size_t i=0;i<n;i++)sum+=f(rows[i][1],rows[i][2]);}
 clock_gettime(CLOCK_MONOTONIC_RAW,&b);
 printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((b.tv_sec-a.tv_sec)*1000000000LL+b.tv_nsec-a.tv_nsec));
}
