// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous supplied numerical byte values only. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
#include <assert.h>
typedef uint64_t (*fn)(const void*,uint64_t,uint64_t);
struct row{uint32_t n,seed,align,want;uint8_t bytes[4136];};
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
int main(int argc,char**argv){
 assert(argc==4);unsigned nr=atoi(argv[2]),rounds=atoi(argv[3]);assert(nr&&rounds);
 struct row*r=calloc(nr,sizeof(*r)),*orig=calloc(nr,sizeof(*r));assert(r&&orig&&fread(r,sizeof(*r),nr,stdin)==nr&&getchar()==EOF);memcpy(orig,r,sizeof(*r)*nr);
 void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);fn f=(fn)dlsym(h,"native_linux_xxh32_supplied_values_v1");assert(f);
 uint64_t a=0,b=0,sum=0;
 for(unsigned round=0;round<=rounds;round++){
  uint64_t t=ns();
  for(unsigned i=0;i<nr;i++){struct row*x=r+i;assert(x->n<=4096&&x->align<=7);uint64_t got=f(x->bytes+16+x->align,x->n,x->seed);assert(got==x->want);sum+=got;}
  uint64_t dt=ns()-t;if(!round)a=dt;else b+=dt;
  assert(!memcmp(r,orig,sizeof(*r)*nr));
 }
 printf("{\"first_ns\":%llu,\"hot_ns\":%llu,\"checked_calls\":%llu,\"checksum\":%llu}\n",(unsigned long long)a,(unsigned long long)b,(unsigned long long)(rounds+1)*nr,(unsigned long long)sum);
 free(r);free(orig);dlclose(h);
}
