/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#define N 10200
#define STRIDE (N+32)
typedef uint64_t(*hfn)(void*,uint64_t,int64_t,int64_t);
typedef int(*cfn)(int*,int*,int,int);
struct row{int32_t a,b;uint32_t strict;unsigned char *before,*after;};
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
int main(int argc,char**argv){assert(argc==7);unsigned count=atoi(argv[3]),reps=atoi(argv[4]),orig=atoi(argv[5]),strict=atoi(argv[6]);FILE*in=fopen(argv[2],"rb");assert(in&&reps);struct row*r=calloc(count,sizeof(*r));assert(r);
 for(unsigned i=0;i<count;i++){assert(fread(&r[i],12,1,in)==1);r[i].before=malloc(N);r[i].after=malloc(N);assert(r[i].before&&r[i].after&&fread(r[i].before,N,1,in)==1&&fread(r[i].after,N,1,in)==1);}assert(fgetc(in)==EOF&&!fclose(in));
 unsigned char*out=malloc((size_t)count*STRIDE);assert(out);void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);void*f=dlsym(l,orig?"ref_proc8":"native_linux_dhry_proc8_supplied_v1");assert(f);
 uint64_t call=0,whole=0,accum=0;unsigned calls=0;
 for(unsigned j=0;j<reps+1;j++){uint64_t start=ns();for(unsigned i=0;i<count;i++){unsigned char*p=out+(size_t)i*STRIDE;memset(p,0xa7,16);memcpy(p+16,r[i].before,N);memset(p+16+N,0x83,16);}
 uint64_t c0=ns();
 for(unsigned i=0;i<count;i++){if(strict&&!r[i].strict)continue;unsigned char*p=out+(size_t)i*STRIDE+16;uint64_t got=orig?(uint64_t)((cfn)f)((int*)p,(int*)(p+200),r[i].a,r[i].b):((hfn)f)(p,N,r[i].a,r[i].b);assert(got==5);}
 uint64_t c1=ns();for(unsigned i=0;i<count;i++){if(strict&&!r[i].strict)continue;unsigned char*p=out+(size_t)i*STRIDE;assert(!memcmp(p+16,r[i].after,N));for(unsigned k=0;k<16;k++)assert(p[k]==0xa7&&p[16+N+k]==0x83);if(j){accum+=p[16]+p[N+15];calls++;}}
 uint64_t end=ns();if(j){call+=c1-c0;whole+=end-start;}}
 assert(whole>=call&&call>0);printf("{\"call_ns\":%llu,\"whole_ns\":%llu,\"calls\":%u,\"checksum\":%llu}\n",(unsigned long long)call,(unsigned long long)whole,calls,(unsigned long long)accum);
 for(unsigned i=0;i<count;i++){free(r[i].before);free(r[i].after);}free(r);free(out);assert(!dlclose(l));return 0;}
