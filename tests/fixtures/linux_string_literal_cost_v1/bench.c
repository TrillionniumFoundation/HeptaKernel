/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only copied literal performance, exact original generic body vs HIA. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <inttypes.h>
#include "lengths.inc"
extern size_t original_strlen(const char*);
extern size_t original_strnlen(const char*,size_t);
extern char *original_strchr(const char*,int);
extern char *original_strrchr(const char*,int);
extern void original_fill_benchmark(unsigned char*,size_t);
extern uint64_t native_linux_strlen_v1(const void*,uint64_t);
extern uint64_t native_linux_strnlen_v1(const void*,uint64_t,uint64_t);
extern uint64_t native_linux_strchr_v1(const void*,uint64_t,uint64_t);
extern uint64_t native_linux_strrchr_v1(const void*,uint64_t,uint64_t);
typedef uint64_t(*call_fn)(const unsigned char*,uint64_t);
#define NOINLINE __attribute__((noinline))
static NOINLINE uint64_t c0(const unsigned char*p,uint64_t n){(void)n;return original_strlen((const char*)p);}
static NOINLINE uint64_t c1(const unsigned char*p,uint64_t n){return original_strnlen((const char*)p,n);}
static NOINLINE uint64_t c2(const unsigned char*p,uint64_t n){(void)n;return (const unsigned char*)original_strchr((const char*)p,0)-p;}
static NOINLINE uint64_t c3(const unsigned char*p,uint64_t n){(void)n;return (const unsigned char*)original_strrchr((const char*)p,0)-p;}
static NOINLINE uint64_t h0(const unsigned char*p,uint64_t n){return native_linux_strlen_v1(p,n+1);}
static NOINLINE uint64_t h1(const unsigned char*p,uint64_t n){return native_linux_strnlen_v1(p,n+1,n);}
static NOINLINE uint64_t h2(const unsigned char*p,uint64_t n){return native_linux_strchr_v1(p,n+1,0);}
static NOINLINE uint64_t h3(const unsigned char*p,uint64_t n){return native_linux_strrchr_v1(p,n+1,0);}
static call_fn cfs[]={c0,c1,c2,c3},hfs[]={h0,h1,h2,h3};
static uint64_t now_ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
static uint64_t timed(call_fn fn,const unsigned char*p,uint64_t n,uint64_t iters){
 call_fn volatile fp=fn;uint64_t sum=0;uint64_t warm=iters<256?iters:256;
 for(uint64_t j=0;j<warm;j++)sum+=fp(p,n);assert(sum==warm*n);sum=0;
 uint64_t t=now_ns();
 for(uint64_t j=0;j<iters;j++)sum+=fp(p,n);
 uint64_t elapsed=now_ns()-t;assert(sum==iters*n&&elapsed);return elapsed;
}
int main(int argc,char**argv){assert(argc==2);unsigned initial=atoi(argv[1]);assert(initial<2);
 _Alignas(64) unsigned char buf[4097],copy[4097];original_fill_benchmark(buf,sizeof(buf));memcpy(copy,buf,sizeof(buf));
 assert(buf[4096]==0);for(unsigned i=0;i<4096;i++)assert(buf[i]);printf("input ");for(unsigned i=0;i<sizeof(buf);i++)printf("%02x",buf[i]);puts("");
 for(unsigned op=0;op<4;op++)for(unsigned li=0;li<sizeof(bench_lens)/sizeof(bench_lens[0]);li++){
  uint64_t n=bench_lens[li],iters=1000000/(n?n:1);if(iters>16384)iters=16384;
  const unsigned char*bp=buf+4096-n;assert(cfs[op](bp,n)==n&&hfs[op](bp,n)==n);
  for(unsigned round=0;round<3;round++){
   unsigned mode=(initial+round+op+li)&1;uint64_t t[4];unsigned kinds[4]={mode,1-mode,1-mode,mode};
   for(unsigned i=0;i<4;i++)t[i]=timed(kinds[i]?hfs[op]:cfs[op],bp,n,iters);
   printf("%u %u %" PRIu64 " %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 "\n",op,li,iters,round,mode,t[0],t[1],t[2],t[3]);
  }
 }
 assert(!memcmp(buf,copy,sizeof(buf)));puts("unchanged");
 return 0;
}
