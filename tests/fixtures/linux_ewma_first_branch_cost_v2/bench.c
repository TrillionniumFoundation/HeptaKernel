// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef uint64_t (*f4)(uint64_t,uint64_t,uint64_t,uint64_t);
typedef uint64_t (*f3)(uint64_t,uint64_t,uint64_t);
typedef uint64_t (*f2)(uint64_t,uint64_t);
typedef uint64_t (*fc)(uint64_t,uint64_t,unsigned,unsigned,unsigned);
struct row{uint64_t i,v,p,w,want;};
static uint64_t stamp(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
int main(int argc,char**argv){assert(argc==7);size_t n=(size_t)strtoull(argv[2],0,10),reps=(size_t)strtoull(argv[3],0,10);int mode=atoi(argv[4]),is32=atoi(argv[5]),isC=atoi(argv[6]);assert(n&&reps&&mode>=0&&mode<3&&!(isC&&(is32||mode)));struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,stdin)==n&&getchar()==EOF);const char*symbols[2][3]={{"native_linux_ewma_add_copied_v1","native_linux_ewma_read_copied_v1","native_linux_ewma_profile_valid_v1"},{"native_linux_ewma_add_copied_ilp32_v1","native_linux_ewma_read_copied_ilp32_v1","native_linux_ewma_profile_valid_ilp32_v1"}};void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);void*p=dlsym(h,isC?"original_value":symbols[is32][mode]);assert(p);f4 x4;f3 x3;f2 x2;fc xc;memcpy(&x4,&p,sizeof(x4));memcpy(&x3,&p,sizeof(x3));memcpy(&x2,&p,sizeof(x2));memcpy(&xc,&p,sizeof(xc));uint64_t sum=0,first=0,hot=0;
 for(size_t rep=0;rep<=reps;rep++){uint64_t t=stamp();if(isC){for(size_t j=0;j<n;j++){uint64_t v=xc(r[j].i,r[j].v,(unsigned)r[j].p,(unsigned)r[j].w,0);assert(v==r[j].want);sum+=v;}}else if(mode==0){for(size_t j=0;j<n;j++){uint64_t v=x4(r[j].i,r[j].v,r[j].p,r[j].w);assert(v==r[j].want);sum+=v;}}else if(mode==1){for(size_t j=0;j<n;j++){uint64_t v=x3(r[j].i,r[j].p,r[j].w);assert(v==r[j].want);sum+=v;}}else{for(size_t j=0;j<n;j++){uint64_t v=x2(r[j].p,r[j].w);assert(v==r[j].want);sum+=v;}}uint64_t dt=stamp()-t;if(rep)hot+=dt;else first=dt;}
 printf("{\"rows\":%zu,\"reps\":%zu,\"checked_calls\":%zu,\"first_ns\":%" PRIu64 ",\"hot_ns\":%" PRIu64 ",\"checksum\":%" PRIu64 "}\n",n,reps,n*(reps+1),first,hot,sum);dlclose(h);free(r);return 0;}
