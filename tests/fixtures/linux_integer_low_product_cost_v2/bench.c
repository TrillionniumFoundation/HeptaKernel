// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
typedef uint64_t (*f1)(uint64_t);
typedef uint64_t (*f2)(uint64_t,uint64_t);
typedef uint64_t (*fc)(uint64_t,unsigned);
struct row{uint64_t v,b,want;};
static uint64_t now(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
int main(int argc,char**argv){assert(argc==6);size_t n=(size_t)strtoull(argv[2],0,10),reps=(size_t)strtoull(argv[3],0,10);unsigned k=(unsigned)atoi(argv[4]);int orig=atoi(argv[5]);assert(k<4&&n&&reps);struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,stdin)==n&&getchar()==EOF);const char*names[]={"native_linux_hash32_raw_value_v1","native_linux_hash32_slice_value_v1","native_linux_hash64_lp64_slice_value_v1","native_linux_hash64_32math_slice_value_v1"};const char*cn[]={"raw32","original32","original64","original64"};void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);void*p=dlsym(h,orig?cn[k]:names[k]);assert(p);f1 one=(f1)p;f2 two=(f2)p;fc ref=(fc)p;uint64_t sum=0,first=0,hot=0;
 for(size_t rep=0;rep<=reps;rep++){uint64_t t=now();if(!k){for(size_t i=0;i<n;i++){uint64_t x=one(r[i].v);assert(x==r[i].want);sum+=x;}}else if(orig){for(size_t i=0;i<n;i++){uint64_t x=ref(r[i].v,(unsigned)r[i].b);assert(x==r[i].want);sum+=x;}}else{for(size_t i=0;i<n;i++){uint64_t x=two(r[i].v,r[i].b);assert(x==r[i].want);sum+=x;}}uint64_t dt=now()-t;if(rep)hot+=dt;else first=dt;}
 printf("{\"rows\":%zu,\"reps\":%zu,\"checked_calls\":%zu,\"first_ns\":%" PRIu64 ",\"hot_ns\":%" PRIu64 ",\"checksum\":%" PRIu64 "}\n",n,reps,n*(reps+1),first,hot,sum);dlclose(h);free(r);return 0;}
