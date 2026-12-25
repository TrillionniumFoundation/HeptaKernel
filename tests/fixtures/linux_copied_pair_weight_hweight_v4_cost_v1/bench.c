#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t(*fn_t)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
enum{N=32768,REP=2,ROUNDS=4};
struct supplied {uint64_t a,b,c,d,bits;};static struct supplied vals[N];
static uint64_t next(uint64_t x){x^=x<<13;x^=x>>7;x^=x<<17;return x;}
static uint64_t now(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))exit(9);return(uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t model(struct supplied x,unsigned op){uint64_t n=0,u=x.a&(op?~x.c:x.c),v=x.b&(op?~x.d:x.d);for(unsigned j=0;j<x.bits;j++)n+=j<64?(u>>j)&1:(v>>(j-64))&1;return n;}
static uint64_t measure(fn_t f){uint64_t y=0;for(unsigned r=0;r<REP;r++)for(unsigned i=0;i<N;i++){struct supplied x=vals[i];y+=f(x.a,x.b,x.c,x.d,x.bits);}return y;}
int main(int argc,char**argv){
 if(argc!=6)return 1;unsigned op=(unsigned)atoi(argv[3]),band=(unsigned)atoi(argv[4]),flip=(unsigned)atoi(argv[5]);if(op>1||band>2||flip>1)return 2;
 const char*n=op?"native_linux_copied_pair_andnot_weight2_direct_v2":"native_linux_copied_pair_and_weight2_direct_v2";fn_t f[2];void*h[2];for(unsigned i=0;i<2;i++){h[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);if(!h[i])return 3;*(void**)(&f[i])=dlsym(h[i],n);if(!f[i])return 4;}
 uint64_t x=UINT64_C(0x123456789abcdef),want=0;for(unsigned i=0;i<N;i++){vals[i].a=x=next(x);vals[i].b=x=next(x);vals[i].c=x=next(x);vals[i].d=x=next(x);vals[i].bits=band==2?0:((i&63)+1+64*band);want+=model(vals[i],op);}want*=REP;
 for(unsigned i=0;i<2;i++)if(measure(f[i])!=want)return 5;
 const unsigned order[4]={0,1,1,0};for(unsigned r=0;r<ROUNDS;r++)for(unsigned i=0;i<4;i++){unsigned k=order[i]^flip;uint64_t t=now(),g=measure(f[k]),elapsed=now()-t;if(g!=want||!elapsed)return 6;printf("%u %u %u %llu %llu\n",r,i,k,(unsigned long long)elapsed,(unsigned long long)g);}
 return 0;
}
