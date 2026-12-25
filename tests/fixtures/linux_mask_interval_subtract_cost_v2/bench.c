// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <string.h>
typedef uint64_t (*f3)(uint64_t,uint64_t,uint64_t);
typedef uint64_t (*f4)(uint64_t,uint64_t,uint64_t,uint64_t);
typedef uint64_t (*c3)(uint64_t,int,int);
struct row{uint64_t a,b,c,d,want;};
static uint64_t ts(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
int main(int argc,char**argv){assert(argc==6);size_t n=(size_t)strtoull(argv[2],0,10),reps=(size_t)strtoull(argv[3],0,10);int kind=atoi(argv[4]),orig=atoi(argv[5]);assert(kind>=0&&kind<=2&&orig>=0&&orig<=1&&!(kind==2&&orig)&&n&&reps);struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,stdin)==n&&getchar()==EOF);const char*names[]={"native_linux_mask_interval_value_v1","native_linux_mask_interval128_value_v1","native_linux_mask_shape_composed_value_v1"};void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);void*p=dlsym(h,orig?"original":names[kind]);assert(p);f3 x3;f4 x4;c3 ox;memcpy(&x3,&p,sizeof(x3));memcpy(&x4,&p,sizeof(x4));memcpy(&ox,&p,sizeof(ox));uint64_t sum=0,first=0,hot=0;
 for(size_t rd=0;rd<=reps;rd++){uint64_t t=ts();if(orig){for(size_t i=0;i<n;i++){uint64_t v=ox(r[i].a,(int)r[i].b,(int)r[i].c);assert(v==r[i].want);sum+=v;}}else if(kind==2){for(size_t i=0;i<n;i++){uint64_t v=x4(r[i].a,r[i].b,r[i].c,r[i].d);assert(v==r[i].want);sum+=v;}}else{for(size_t i=0;i<n;i++){uint64_t v=x3(r[i].a,r[i].b,r[i].c);assert(v==r[i].want);sum+=v;}}uint64_t dt=ts()-t;if(rd)hot+=dt;else first=dt;}
 printf("{\"rows\":%zu,\"reps\":%zu,\"checked_calls\":%zu,\"first_ns\":%" PRIu64 ",\"hot_ns\":%" PRIu64 ",\"checksum\":%" PRIu64 "}\n",n,reps,n*(reps+1),first,hot,sum);dlclose(h);free(r);return 0;}
