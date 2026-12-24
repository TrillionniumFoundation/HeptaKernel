/* SPDX-License-Identifier: GPL-2.0-only */
/* Isolated copied integer host measurement, not allocation. */
#define _GNU_SOURCE
#include <stdint.h>
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
#include <string.h>
#define ROWS 4096u
#define PASSES 32u
typedef uint32_t (*entry)(uint64_t,uint32_t);
static uint64_t n[ROWS];static uint32_t profile[ROWS];
static uint64_t rng=0xb97f4a7c15ULL;
static uint64_t next(void){rng+=0x9e3779b97f4a7c15ULL;uint64_t z=rng;z=(z^(z>>30))*0xbf58476d1ce4e5b9ULL;z=(z^(z>>27))*0x94d049bb133111ebULL;return z^(z>>31);}
static void generate(void){
    for(unsigned i=0;i<ROWS;i++){profile[i]=12+2*(i%3);uint64_t d=1ULL<<(profile[i]-9);n[i]=next();if(i%3==0)n[i]%=d*260;if(i%7==0)n[i]=UINT64_MAX-(i%(2*d));if(i%29==0)profile[i]=17;}
}
static uint32_t model(unsigned i){uint32_t p=profile[i];if(p!=12&&p!=14&&p!=16)return UINT32_MAX;uint64_t d=1ULL<<(p-9),q=(n[i]+d-1)/d;return q>256?256:(uint32_t)q;}
static entry load(const char *p){void *h=dlopen(p,RTLD_NOW|RTLD_LOCAL);if(!h){fprintf(stderr,"%s\n",dlerror());exit(2);}entry f=(entry)dlsym(h,"native_linux_blk_sector_page_count_value_v1");assert(f);return f;}
static uint64_t now_ns(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;}
static uint64_t measure(entry f,uint64_t *ns){
    uint64_t digest=0xcbf29ce484222325ULL,start=now_ns();
    for(unsigned pass=0;pass<PASSES;pass++)for(unsigned i=0;i<ROWS;i++)digest=(digest^f(n[i],profile[i]))*0x100000001b3ULL;
    *ns=now_ns()-start;return digest;
}
int main(int argc,char **argv){
    if(argc!=4)return 2;
    entry f[2]={load(argv[1]),load(argv[2])};generate();
    for(unsigned i=0;i<ROWS;i++)assert(f[0](n[i],profile[i])==model(i)&&f[1](n[i],profile[i])==model(i));
    uint64_t t,warm=measure(f[0],&t);assert(measure(f[1],&t)==warm);
    assert(strlen(argv[3])==16);
    for(unsigned i=0;i<16;i++){char k=argv[3][i];assert(k=='A'||k=='B');uint64_t elapsed=0,h=measure(f[k-'A'],&elapsed);assert(h==warm);printf("%c,%llu,%016llx\n",k,(unsigned long long)elapsed,(unsigned long long)h);}
    return 0;
}
