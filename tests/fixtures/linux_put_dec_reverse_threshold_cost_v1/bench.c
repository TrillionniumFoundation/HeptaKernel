/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef uint64_t(*entry)(void*,uint64_t,uint64_t,uint64_t);
struct row{uint64_t v,m,n;unsigned char expected[16];};
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t sweep(entry fn,const struct row *rows,size_t n,unsigned mode,unsigned reps){
 uint64_t accum=0;for(unsigned j=0;j<reps;j++)for(size_t i=0;i<n;i++){const struct row*r=rows+i;if(r->m!=mode)continue;_Alignas(2) unsigned char dst[16];memset(dst,0xa5,sizeof(dst));uint64_t got=fn(dst,sizeof(dst),r->v,mode);assert(got==r->n&&!memcmp(dst,r->expected,sizeof(dst)));accum+=got+dst[0]+dst[7];}return accum;
}
int main(int argc,char**argv){assert(argc==7);const unsigned n=atoi(argv[3]),mode=atoi(argv[4]),reps=atoi(argv[5]);assert(mode<2&&reps>0);FILE*f=fopen(argv[2],"rb");assert(f);struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,f)==n&&fgetc(f)==EOF&&!fclose(f));
 void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);entry fn=(entry)dlsym(l,argv[6]);assert(fn);unsigned count=0;for(unsigned i=0;i<n;i++)if(r[i].m==mode)count++;
 uint64_t check=sweep(fn,r,n,mode,1),start=ns(),data=sweep(fn,r,n,mode,reps),end=ns();assert(data==check*reps&&sweep(fn,r,n,mode,1)==check&&end>start);printf("{\"ns\":%llu,\"calls\":%u,\"check\":%llu,\"prepost_calls\":%u}\n",(unsigned long long)(end-start),count*reps,(unsigned long long)data,count*2);free(r);assert(!dlclose(l));return 0;}
