#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t(*fn_t)(uint64_t);
enum{N=32768,REP=2,ROUNDS=4};
static uint64_t vals[N];
static uint64_t next(uint64_t x){x^=x<<13;x^=x>>7;x^=x<<17;return x;}
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(9);return(uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t model(uint64_t x){uint64_t y=0;for(unsigned i=0;i<8;i++)y^=(x>>i)&1;return y;}
static uint64_t measure(fn_t f){uint64_t y=0;for(unsigned r=0;r<REP;r++)for(unsigned i=0;i<N;i++)y+=f(vals[i]);return y;}
int main(int argc,char**argv){
 if(argc!=5)return 1;unsigned flip=(unsigned)atoi(argv[4]);if(flip>1)return 2;fn_t f[3];void*h[3];
 for(unsigned i=0;i<3;i++){h[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);if(!h[i])return 3;*(void**)(&f[i])=dlsym(h[i],i==2?"parity_value":"native_linux_parity8_value_v1");if(!f[i])return 4;}
 uint64_t x=UINT64_C(0x123456789abcdef),want=0;for(unsigned i=0;i<N;i++){vals[i]=x=next(x);want+=model(x);}want*=REP;
 for(unsigned i=0;i<3;i++)if(measure(f[i])!=want)return 5;
 const unsigned perm[6][3]={{0,1,2},{1,2,0},{2,0,1},{2,1,0},{1,0,2},{0,2,1}};
 for(unsigned r=0;r<ROUNDS;r++)for(unsigned p=0;p<6;p++)for(unsigned i=0;i<3;i++){unsigned k=perm[flip?5-p:p][i];uint64_t t=now(),g=measure(f[k]),elapsed=now()-t;if(g!=want||!elapsed)return 6;printf("%u %u %u %u %llu %llu\n",r,p,i,k,(unsigned long long)elapsed,(unsigned long long)g);}
 return 0;
}
