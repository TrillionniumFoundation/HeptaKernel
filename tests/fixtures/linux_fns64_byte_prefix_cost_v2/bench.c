// SPDX-License-Identifier: GPL-2.0-only
/* Actual direct anonymous supplied-number comparison. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <assert.h>
#include <dlfcn.h>
#include <string.h>
typedef uint64_t(*f1)(uint64_t);
typedef uint64_t(*f2)(uint64_t,uint64_t);
struct row{uint64_t kind,x,n,want;};
static uint64_t now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;}
int main(int ac,char**av){
 assert(ac==5);unsigned nr=atoi(av[2]),rounds=atoi(av[3]);assert(nr&&rounds);
 struct row*r=calloc(nr,sizeof(*r));assert(r&&fread(r,sizeof(*r),nr,stdin)==nr&&getchar()==EOF);
 unsigned count[4]={0},start[4]={0},at=0;
 for(unsigned i=0;i<nr;i++){assert(r[i].kind<4);if(i)assert(r[i].kind>=r[i-1].kind);count[r[i].kind]++;}
 for(unsigned m=0;m<4;m++){assert(count[m]);start[m]=at;at+=count[m];}assert(at==nr);
 void*h=dlopen(av[1],RTLD_NOW|RTLD_LOCAL);assert(h);int native=!strcmp(av[4],"native");assert(native||!strcmp(av[4],"C"));
 f1 parity=(f1)dlsym(h,native?"native_linux_parity8_value_v1":"parity_value");f2 fns=(f2)dlsym(h,native?"native_linux_fns64_value_v1":"fns_value");assert(parity&&fns);
 uint64_t first[4]={0},hot[4]={0},sum[4]={0};
 for(unsigned rd=0;rd<=rounds;rd++){
  for(unsigned m=0;m<4;m++){uint64_t a=now();if(!m){for(unsigned i=start[m];i<start[m]+count[m];i++){uint64_t x=parity(r[i].x);assert(x==r[i].want);sum[m]+=x;}}
    else {for(unsigned i=start[m];i<start[m]+count[m];i++){uint64_t x=fns(r[i].x,r[i].n);assert(x==r[i].want);sum[m]+=x;}}
    uint64_t dt=now()-a;if(rd)hot[m]+=dt;else first[m]=dt;
  }
 }
 printf("{\"first_ns\":[");for(unsigned m=0;m<4;m++)printf("%s%llu",m?",":"",(unsigned long long)first[m]);
 printf("],\"hot_ns\":[");for(unsigned m=0;m<4;m++)printf("%s%llu",m?",":"",(unsigned long long)hot[m]);
 printf("],\"checksums\":[");for(unsigned m=0;m<4;m++)printf("%s%llu",m?",":"",(unsigned long long)sum[m]);
 printf("],\"rows\":[");for(unsigned m=0;m<4;m++)printf("%s%u",m?",":"",count[m]);
 printf("],\"checked_calls\":%llu}\n",(unsigned long long)(rounds+1)*nr);free(r);
}
