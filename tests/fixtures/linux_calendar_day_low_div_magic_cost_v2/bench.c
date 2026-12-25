// SPDX-License-Identifier: GPL-2.0-only
/* Direct ordinary supplied day-number and mode value caller, no actual clock. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <assert.h>
#include <dlfcn.h>
#include <string.h>
typedef uint64_t(*fn)(uint64_t,uint64_t);
struct row{uint64_t kind,raw,mode,want;};
static uint64_t now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;}
int main(int ac,char**av){
 assert(ac==6);unsigned nr=atoi(av[2]),rounds=atoi(av[3]);assert(nr&&rounds);int native=!strcmp(av[4],"native");assert(native||!strcmp(av[4],"C"));
 unsigned k=atoi(av[5]);assert(k==4 || (native&&k==6));
 struct row*r=calloc(nr,sizeof(*r));assert(r&&fread(r,sizeof(*r),nr,stdin)==nr&&getchar()==EOF);
 unsigned count[6]={0},start[6]={0},at=0;
 for(unsigned i=0;i<nr;i++){assert(r[i].kind<k);if(i)assert(r[i].kind>=r[i-1].kind);count[r[i].kind]++;}
 for(unsigned m=0;m<k;m++){assert(count[m]);start[m]=at;at+=count[m];}assert(at==nr);
 void*h=dlopen(av[1],RTLD_NOW|RTLD_LOCAL);assert(h);fn f=(fn)dlsym(h,native?"native_linux_calendar_day_copied_value_v1":"original_day");assert(f);
 uint64_t first[6]={0},hot[6]={0},sum[6]={0};
 for(unsigned rd=0;rd<=rounds;rd++)for(unsigned m=0;m<k;m++){uint64_t a=now();for(unsigned i=start[m];i<start[m]+count[m];i++){uint64_t x=f(r[i].raw,r[i].mode);assert(x==r[i].want);sum[m]+=x;}uint64_t dt=now()-a;if(rd)hot[m]+=dt;else first[m]=dt;}
 printf("{\"first_ns\":[");for(unsigned m=0;m<k;m++)printf("%s%llu",m?",":"",(unsigned long long)first[m]);
 printf("],\"hot_ns\":[");for(unsigned m=0;m<k;m++)printf("%s%llu",m?",":"",(unsigned long long)hot[m]);
 printf("],\"checksums\":[");for(unsigned m=0;m<k;m++)printf("%s%llu",m?",":"",(unsigned long long)sum[m]);
 printf("],\"rows\":[");for(unsigned m=0;m<k;m++)printf("%s%u",m?",":"",count[m]);
 printf("],\"checked_calls\":%llu}\n",(unsigned long long)(rounds+1)*nr);free(r);
}
