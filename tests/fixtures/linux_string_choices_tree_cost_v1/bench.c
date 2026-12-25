/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define INVALID (UINT64_C(1)<<63)
typedef uint64_t(*hfn)(void*,uint64_t,uint64_t,uint64_t);
typedef const char*(*cfn)(uint64_t,uint64_t);
struct row{uint64_t selector,v,cap,rc;unsigned char expect[16];};
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static int group(uint64_t selector){return selector<12?0:selector<22?1:2;}
static uint64_t ref(cfn fn,unsigned char*dst,uint64_t cap,uint64_t sel,uint64_t v){assert(sel<=22&&cap<=16);const char *s=fn(sel,v);size_t n=strlen(s);if(n>=cap)return INVALID;memcpy(dst,s,n+1);return n;}
static uint64_t sweep(void*f,int original,struct row*r,size_t n,unsigned grp,unsigned reps){uint64_t sum=0;for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++){if(group(r[i].selector)!=(int)grp)continue;unsigned char dst[16];memset(dst,'X',sizeof(dst));uint64_t actual=original?ref((cfn)f,dst,r[i].cap,r[i].selector,r[i].v):((hfn)f)(dst,r[i].cap,r[i].selector,r[i].v);assert(actual==r[i].rc&&!memcmp(dst,r[i].expect,16));sum+=actual+dst[0]+dst[8];}return sum;}
int main(int argc,char**argv){assert(argc==7);unsigned n=atoi(argv[3]),grp=atoi(argv[4]),reps=atoi(argv[5]),orig=atoi(argv[6]);assert(grp<3&&reps);FILE*in=fopen(argv[2],"rb");assert(in);struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,in)==n&&fgetc(in)==EOF&&!fclose(in));unsigned count=0;for(unsigned i=0;i<n;i++)if(group(r[i].selector)==(int)grp)count++;
 void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);void*f=dlsym(l,orig?"original_label":"native_linux_string_choices_literal_v1");assert(f);uint64_t check=sweep(f,orig,r,n,grp,1),start=ns(),actual=sweep(f,orig,r,n,grp,reps),end=ns();assert(actual==check*reps&&sweep(f,orig,r,n,grp,1)==check&&end>start);
 printf("{\"ns\":%llu,\"calls\":%u,\"prepost_calls\":%u,\"checksum\":%llu}\n",(unsigned long long)(end-start),count*reps,count*2,(unsigned long long)actual);free(r);assert(!dlclose(l));return 0;}
