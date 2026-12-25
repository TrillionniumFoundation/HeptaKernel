/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
typedef uint64_t(*h2)(int64_t,int64_t,uint64_t);
typedef uint64_t(*h4)(uint64_t,uint64_t);
typedef uint64_t(*h5)(void);
typedef uint64_t(*c2)(int,int,unsigned);
typedef uint64_t(*c4)(unsigned,uint32_t);
struct row{int64_t a,b;uint64_t expected,group,defined;};
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t sweep(void*f,struct row*r,size_t count,unsigned group,unsigned reps,int orig,int strict){uint64_t sum=0;
 for(unsigned j=0;j<reps;j++)for(size_t i=0;i<count;i++){struct row*x=r+i;if(x->group!=group||(strict&&!x->defined))continue;uint64_t got;
 if(orig){if(!group)got=((c2)f)((int)x->a,(int)x->b,65);else got=((c4)f)((unsigned)x->a,(uint32_t)x->b);}
 else{if(!group)got=((h2)f)(x->a,x->b,65);else if(group==1)got=((h4)f)((uint64_t)x->a,(uint64_t)x->b);else got=((h5)f)();}
 assert(got==x->expected);sum+=got+1;}return sum;}
int main(int argc,char**argv){assert(argc==8);unsigned n=atoi(argv[3]),group=atoi(argv[4]),reps=atoi(argv[5]),orig=atoi(argv[6]),strict=atoi(argv[7]);assert(group<3&&reps);FILE*in=fopen(argv[2],"rb");assert(in);struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,in)==n&&fgetc(in)==EOF&&!fclose(in));unsigned count=0;for(unsigned i=0;i<n;i++)if(r[i].group==group&&(!strict||r[i].defined))count++;
 const char*h[]={"native_linux_dhry_proc2_supplied_v1","native_linux_dhry_proc4_supplied_v1","native_linux_dhry_proc5_supplied_v1"},*c[]={"ref_proc2","ref_proc4","ref_proc5"};void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);void*f=dlsym(l,orig?c[group]:h[group]);assert(f);
 uint64_t check=sweep(f,r,n,group,1,orig,strict),start=ns(),data=sweep(f,r,n,group,reps,orig,strict),end=ns();assert(data==check*reps&&sweep(f,r,n,group,1,orig,strict)==check&&end>start);printf("{\"ns\":%llu,\"calls\":%u,\"prepost_calls\":%u,\"checksum\":%llu}\n",(unsigned long long)(end-start),count*reps,count*2,(unsigned long long)data);free(r);assert(!dlclose(l));return 0;}
