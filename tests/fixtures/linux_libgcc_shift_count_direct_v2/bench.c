#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
typedef bool (*fn_t)(int64_t);
enum{N=32768,REP=2,ROUNDS=4};static int64_t values[N];
static uint64_t next(uint64_t x){x^=x<<13;x^=x>>7;x^=x<<17;return x;}
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(9);return(uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
static uint64_t measure(fn_t fn){uint64_t s=0;for(unsigned r=0;r<REP;r++)for(unsigned i=0;i<N;i++)s+=fn(values[i]);return s;}
int main(int argc,char **argv){
 if(argc!=5)return 1;fn_t fn[3];void*h[3];for(unsigned i=0;i<3;i++){h[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);if(!h[i])return 2;*(void**)(&fn[i])=dlsym(h[i],i==2?"ordinary_adapter_c":"native_linux_libgcc_shift_count_valid_v1");if(!fn[i])return 3;}
 uint64_t x=UINT64_C(0x123456789abcdef),want=0;
 for(unsigned i=0;i<N;i++){x=next(x);switch(i&3){case 0:values[i]=(int64_t)x;break;case 1:values[i]=x&63;break;case 2:values[i]=-(int64_t)(x&127);break;default:values[i]=(x&127)+32;}want+=values[i]>=0&&values[i]<=63;}want*=REP;
 for(unsigned i=0;i<3;i++)if(measure(fn[i])!=want)return 4;
 unsigned flip=(unsigned)atoi(argv[4]);if(flip>1)return 5;const unsigned perm[6][3]={{0,1,2},{1,2,0},{2,0,1},{2,1,0},{1,0,2},{0,2,1}};
 for(unsigned r=0;r<ROUNDS;r++)for(unsigned p=0;p<6;p++)for(unsigned i=0;i<3;i++){unsigned k=perm[flip?5-p:p][i];uint64_t t=now(),actual=measure(fn[k]),elapsed=now()-t;if(actual!=want||!elapsed)return 6;printf("%u %u %u %u %llu %llu\n",r,p,i,k,(unsigned long long)elapsed,(unsigned long long)actual);}
 return 0;
}
