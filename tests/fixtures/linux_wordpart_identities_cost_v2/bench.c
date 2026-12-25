// SPDX-License-Identifier: GPL-2.0-only
/* Pure anonymous numeric inputs: common direct ordinary function-pointer caller. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <assert.h>
#include <dlfcn.h>
#include <string.h>
typedef uint64_t (*fn)(uint64_t);
struct row{uint64_t mode,x,want;};
static uint64_t now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;}
int main(int ac,char**av){
 assert(ac==5);unsigned nr=atoi(av[2]),rounds=atoi(av[3]);assert(nr&&rounds);
 struct row*r=calloc(nr,sizeof(*r));assert(r&&fread(r,sizeof(*r),nr,stdin)==nr&&getchar()==EOF);
 unsigned count[6]={0},start[6]={0},at=0;
 for(unsigned i=0;i<nr;i++){assert(r[i].mode<6);if(i)assert(r[i].mode>=r[i-1].mode);count[r[i].mode]++;}
 for(unsigned m=0;m<6;m++){assert(count[m]);start[m]=at;at+=count[m];}assert(at==nr);
 void*h=dlopen(av[1],RTLD_NOW|RTLD_LOCAL);assert(h);const char*n[6]={"native_linux_upper32_value_v1","native_linux_lower32_value_v1","native_linux_upper16_value_v1","native_linux_lower16_value_v1","native_linux_repeat_byte_value_v1","native_linux_repeat_byte_u32_value_v1"};fn f[6];
 for(unsigned m=0;m<6;m++){char name[64];if(!strcmp(av[4],"native"))f[m]=(fn)dlsym(h,n[m]);else {assert(!strcmp(av[4],"wide"));assert(snprintf(name,sizeof(name),"%s_%u",av[4],m)>0);f[m]=(fn)dlsym(h,name);}assert(f[m]);}
 uint64_t first[6]={0},hot[6]={0},sum[6]={0};
 for(unsigned rd=0;rd<=rounds;rd++)for(unsigned m=0;m<6;m++){fn g=f[m];uint64_t a=now();for(unsigned i=start[m];i<start[m]+count[m];i++){uint64_t x=g(r[i].x);assert(x==r[i].want);sum[m]+=x;}uint64_t dt=now()-a;if(rd)hot[m]+=dt;else first[m]=dt;}
 printf("{\"first_ns\":[");for(unsigned m=0;m<6;m++)printf("%s%llu",m?",":"",(unsigned long long)first[m]);
 printf("],\"hot_ns\":[");for(unsigned m=0;m<6;m++)printf("%s%llu",m?",":"",(unsigned long long)hot[m]);
 printf("],\"checksums\":[");for(unsigned m=0;m<6;m++)printf("%s%llu",m?",":"",(unsigned long long)sum[m]);
 printf("],\"rows\":[");for(unsigned m=0;m<6;m++)printf("%s%u",m?",":"",count[m]);
 printf("],\"checked_calls\":%llu}\n",(unsigned long long)(rounds+1)*nr);free(r);
}
