/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <dlfcn.h>
#include <time.h>
typedef uint64_t(*fn)(uint64_t,uint64_t);
struct row{uint64_t entry,word,shift,want;};
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t sweep(fn f,struct row *r,unsigned n,unsigned reps){uint64_t sum=0;for(unsigned j=0;j<reps;j++)for(unsigned i=0;i<n;i++){uint64_t z=f(r[i].word,r[i].shift);assert(z==r[i].want);sum+=z+1;}return sum;}
int main(int argc,char**argv){assert(argc==5);enum{N=22548,REP=32};struct row*r=calloc(N,sizeof(*r)),*sel=calloc(N,sizeof(*sel));assert(r&&sel&&fread(r,sizeof(*r),N,stdin)==N&&fgetc(stdin)==EOF);
 const char *labels[]={"old","repeat","both","C"},*names[]={"native_linux_rol8_v1","native_linux_ror8_v1","native_linux_rol16_v1","native_linux_ror16_v1","native_linux_rol32_v1","native_linux_ror32_v1","native_linux_rol64_v1","native_linux_ror64_v1"};
 void*l[4];for(unsigned i=0;i<4;i++){l[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);assert(l[i]);}
 for(unsigned g=0;g<8;g++){unsigned count=0;for(unsigned i=0;i<N;i++){assert(r[i].entry<8);if(r[i].entry==g)sel[count++]=r[i];}assert(count);
  fn f[4];uint64_t pre[4];for(unsigned i=0;i<4;i++){f[i]=(fn)dlsym(l[i],names[g]);assert(f[i]);pre[i]=sweep(f[i],sel,count,1);assert(pre[i]==pre[0]);}
  for(unsigned pair=0;pair<6;pair++){unsigned order[]={0,1,2,3,3,2,1,0};for(unsigned j=0;j<8;j++){unsigned i=pair%2?3-order[j]:order[j];assert(sweep(f[i],sel,count,1)==pre[i]);uint64_t t0=ns(),got=sweep(f[i],sel,count,REP),t1=ns();assert(t1>t0&&got==pre[i]*REP&&sweep(f[i],sel,count,1)==pre[i]);printf("{\"group\":%u,\"pair\":%u,\"name\":\"%s\",\"calls\":%u,\"prepost_calls\":%u,\"ns\":%llu,\"checksum\":%llu}\n",g,pair,labels[i],count*REP,2*count,(unsigned long long)(t1-t0),(unsigned long long)got);}}
 }
 for(unsigned i=0;i<4;i++)assert(!dlclose(l[i]));free(r);free(sel);return 0;
}
