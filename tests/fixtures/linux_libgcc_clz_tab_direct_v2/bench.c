#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <time.h>
typedef uint64_t (*scalar)(uint64_t);
enum {N=32768, REP=2, ROUNDS=6};
static uint64_t inputs[N];
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(9);return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
static uint64_t model(uint64_t v){uint64_t w=0;while(v){w++;v>>=1;}return w;}
static uint64_t measure(scalar fn){uint64_t s=0;for(unsigned j=0;j<REP;j++)for(unsigned i=0;i<N;i++)s+=fn(inputs[i]);return s;}
int main(int argc,char **argv){
 if(argc!=4)return 1;scalar fn[2];void*h[2];for(unsigned i=0;i<2;i++){h[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);if(!h[i])return 2;*(void**)(&fn[i])=dlsym(h[i],"native_linux_libgcc_clz_tab_byte_value_v1");if(!fn[i])return 3;}
 uint32_t x=0x12345678;uint64_t want=0;for(unsigned i=0;i<N;i++){x^=x<<13;x^=x>>17;x^=x<<5;inputs[i]=x&255;want+=model(inputs[i]);}want*=REP;
 if(measure(fn[0])!=want||measure(fn[1])!=want)return 4;
 unsigned flip=(unsigned)atoi(argv[3]);if(flip>1)return 5;
 for(unsigned r=0;r<ROUNDS;r++){unsigned order[4]={flip,1-flip,1-flip,flip};for(unsigned i=0;i<4;i++){unsigned id=order[i];uint64_t start=now(),actual=measure(fn[id]),elapsed=now()-start;if(actual!=want||!elapsed)return 6;printf("%u %u %u %llu %llu\n",r,i,id,(unsigned long long)elapsed,(unsigned long long)actual);}}
 return 0;
}
