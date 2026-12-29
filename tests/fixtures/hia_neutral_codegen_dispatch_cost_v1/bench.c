// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <sched.h>
#include <time.h>
#include "cases.h"
typedef uint64_t (*entry)(uint64_t,const void*,uint64_t,void*,uint64_t);
static volatile uint64_t sink;
static uint64_t ns(void){struct timespec t;if(clock_gettime(CLOCK_MONOTONIC_RAW,&t))abort();return (uint64_t)t.tv_sec*1000000000ULL+t.tv_nsec;}
int main(int argc,char **argv){
 if(argc!=4)return 2;unsigned invert=(unsigned)atoi(argv[3]);cpu_set_t avail,pin;CPU_ZERO(&avail);
 if(sched_getaffinity(0,sizeof(avail),&avail))return 3;
 int cpu=-1;for(int i=0;i<CPU_SETSIZE;i++)if(CPU_ISSET(i,&avail)){cpu=i;break;}if(cpu<0)return 3;
 CPU_ZERO(&pin);CPU_SET(cpu,&pin);if(sched_setaffinity(0,sizeof(pin),&pin))return 3;
 void *h[2]={dlopen(argv[1],RTLD_NOW|RTLD_LOCAL),dlopen(argv[2],RTLD_NOW|RTLD_LOCAL)};if(!h[0]||!h[1])return 4;
 entry f[2]={(entry)dlsym(h[0],"native_hia_neutral_i386_codegen_dispatch_v1"),(entry)dlsym(h[1],"native_hia_neutral_i386_codegen_dispatch_v1")};if(!f[0]||!f[1])return 4;
 unsigned char out[664],expected[664];unsigned long long loops=512;
 printf("{\"cpu\":%d,\"loops\":%llu,\"observations\":[",cpu,loops);int first=1;
 for(unsigned j=0;j<8;j++){
  unsigned k=invert?7-j:j;const struct test_case *c=&cases[k];
  if(f[0](k,c->input,c->len,expected,c->size)!=c->size||f[1](k,c->input,c->len,out,c->size)!=c->size||memcmp(out,expected,c->size))return 5;
  for(unsigned arm=0;arm<4;arm++){
   unsigned which=(arm==0||arm==3)?0:1;if(invert)which^=1;
   uint64_t checksum=0;uint64_t a=ns();
   for(unsigned long long i=0;i<loops;i++){
    if(f[which](k,c->input,c->len,out,c->size)!=c->size)return 6;
    checksum+=out[(i+16)%c->size]+out[(i*7+13)%c->size];
   }
   uint64_t elapsed=ns()-a;sink^=checksum;
   if(memcmp(out,expected,c->size)||sched_getcpu()!=cpu)return 7;
   printf("%s{\"kind\":%u,\"arm\":%u,\"implementation\":%u,\"elapsed_ns\":%llu,\"checksum\":%llu}",first?"":",",k,arm,which,(unsigned long long)elapsed,(unsigned long long)checksum);first=0;
  }
 }
 puts("]}");return 0;
}
