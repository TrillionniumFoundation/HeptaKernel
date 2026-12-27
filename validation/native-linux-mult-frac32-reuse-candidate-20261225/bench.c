#define _GNU_SOURCE
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
#include <assert.h>
typedef uint32_t(*uf)(uint32_t,uint32_t,uint32_t);
typedef int32_t(*sf)(int32_t,int32_t,int32_t);
typedef bool(*bf)(int32_t,int32_t,int32_t);
static uint32_t rows[60000][7];
int main(int argc,char**argv){assert(argc==4);void*h=dlopen(argv[1],RTLD_LOCAL|RTLD_NOW);assert(h);void*p=dlsym(h,argv[2]);assert(p);int mode=atoi(argv[3]);assert(mode>=0&&mode<=2);uf u=(uf)p;sf s=(sf)p;bf b=(bf)p;
size_t n=fread(rows,sizeof(rows[0]),60000,stdin);assert(n&&n<60000&&feof(stdin));for(size_t i=0;i<n;i++){if(mode==0){assert(rows[i][2]);assert(u(rows[i][0],rows[i][1],rows[i][2])==rows[i][3]);}else if(mode==1){assert(rows[i][5]);assert((uint32_t)s((int32_t)rows[i][0],(int32_t)rows[i][1],(int32_t)rows[i][2])==rows[i][4]);}else assert(b((int32_t)rows[i][0],(int32_t)rows[i][1],(int32_t)rows[i][2])==rows[i][6]);}
uint64_t sum=0;struct timespec a,c;clock_gettime(CLOCK_MONOTONIC_RAW,&a);if(mode==0){for(int r=0;r<64;r++)for(size_t i=0;i<n;i++)sum+=u(rows[i][0],rows[i][1],rows[i][2]);}else if(mode==1){for(int r=0;r<64;r++)for(size_t i=0;i<n;i++)sum+=(uint32_t)s((int32_t)rows[i][0],(int32_t)rows[i][1],(int32_t)rows[i][2]);}else{for(int r=0;r<64;r++)for(size_t i=0;i<n;i++)sum+=b((int32_t)rows[i][0],(int32_t)rows[i][1],(int32_t)rows[i][2]);}clock_gettime(CLOCK_MONOTONIC_RAW,&c);printf("%llu %llu\n",(unsigned long long)sum,(unsigned long long)((c.tv_sec-a.tv_sec)*1000000000LL+c.tv_nsec-a.tv_nsec));}
