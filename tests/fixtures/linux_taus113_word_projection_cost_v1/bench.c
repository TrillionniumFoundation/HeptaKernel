/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
typedef uint64_t(*entry)(uint64_t,uint64_t,void*,uint64_t,uint64_t);
struct row{uint64_t ab,cd,n,q;unsigned char *expect;};
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t sweep(entry f,struct row*r,size_t count,unsigned order,unsigned reps){uint64_t sum=0;for(unsigned j=0;j<reps;j++)for(size_t i=0;i<count;i++){
 struct row*x=r+i;if(x->q!=order)continue;unsigned char dst[4144];const size_t n=x->n+16;memset(dst,0xb7,n+32);assert(f(x->ab,x->cd,dst+16,n,order)==0&&!memcmp(dst+16,x->expect,n));for(unsigned k=0;k<16;k++)assert(dst[k]==0xb7&&dst[n+16+k]==0xb7);sum+=dst[16]+dst[n+15]+n;}return sum;}
int main(int argc,char**argv){assert(argc==7);unsigned n=atoi(argv[3]),order=atoi(argv[4]),reps=atoi(argv[5]);assert(order<2&&reps);FILE*in=fopen(argv[2],"rb");assert(in);struct row*r=calloc(n,sizeof(*r));assert(r);unsigned count=0;uint64_t bytes=0;
 for(unsigned i=0;i<n;i++){assert(fread(r+i,32,1,in)==1&&r[i].n<=4096);r[i].expect=malloc(r[i].n+16);assert(r[i].expect&&fread(r[i].expect,1,r[i].n+16,in)==r[i].n+16);if(r[i].q==order){count++;bytes+=r[i].n;}}assert(fgetc(in)==EOF&&!fclose(in));
 void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);entry f=(entry)dlsym(l,argv[6]);assert(f);uint64_t check=sweep(f,r,n,order,1),start=ns(),actual=sweep(f,r,n,order,reps),end=ns();assert(actual==check*reps&&sweep(f,r,n,order,1)==check&&end>start);
 printf("{\"ns\":%llu,\"calls\":%u,\"prepost_calls\":%u,\"generated_bytes\":%llu,\"checksum\":%llu}\n",(unsigned long long)(end-start),count*reps,count*2,(unsigned long long)(bytes*reps),(unsigned long long)actual);for(unsigned i=0;i<n;i++)free(r[i].expect);free(r);assert(!dlclose(l));return 0;}
