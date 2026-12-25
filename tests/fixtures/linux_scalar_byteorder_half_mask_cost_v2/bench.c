#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
typedef uint64_t(*fn_t)(uint64_t,uint64_t,uint64_t,uint64_t);
enum {N=32768,REP=2,ROUNDS=6};
static uint64_t v[N];
static uint64_t next(uint64_t x){x^=x<<13;x^=x>>7;x^=x<<17;return x;}
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(9);return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t model(uint64_t x,unsigned w,unsigned same){uint64_t mask=w==64?UINT64_MAX:(UINT64_C(1)<<w)-1;if(same)return x&mask;uint64_t a=0;for(unsigned i=0;i<w/8;i++)a=(a<<8)|((x>>(i*8))&255);return a;}
static uint64_t measure(fn_t f,unsigned same){uint64_t acc=0;for(unsigned r=0;r<REP;r++)for(unsigned i=0;i<N;i++){uint64_t p=i&1,t=same?p:1-p;acc+=f(v[i],p,t,1);}return acc;}
int main(int argc,char **argv){
 if(argc!=6)return 1;unsigned mode=(unsigned)atoi(argv[3]),same=(unsigned)atoi(argv[4]),flip=(unsigned)atoi(argv[5]);if(mode>2||same>1||flip>1)return 2;
 const char *names[]={"native_linux_copied_byteorder16_value_v1","native_linux_copied_byteorder32_value_v1","native_linux_copied_byteorder64_value_v1"};unsigned w=16u<<mode;
 fn_t f[2];void*h[2];for(unsigned i=0;i<2;i++){h[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);if(!h[i])return 3;*(void**)(&f[i])=dlsym(h[i],names[mode]);if(!f[i])return 4;}
 uint64_t x=0xd1c0beef13579ULL,want=0;for(unsigned i=0;i<N;i++){v[i]=x=next(x);want+=model(x,w,same);}want*=REP;for(unsigned i=0;i<2;i++)if(measure(f[i],same)!=want)return 5;
 const unsigned order[4]={0,1,1,0};for(unsigned r=0;r<ROUNDS;r++)for(unsigned i=0;i<4;i++){unsigned k=order[i]^flip;uint64_t begin=now(),got=measure(f[k],same),elapsed=now()-begin;if(got!=want||!elapsed)return 6;printf("%u %u %u %llu %llu\n",r,i,k,(unsigned long long)elapsed,(unsigned long long)got);}
 return 0;
}
