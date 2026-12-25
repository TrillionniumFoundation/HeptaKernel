/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
struct row{int64_t a,b,c;uint64_t expected,group,defined;};
typedef uint64_t(*h0)(uint64_t);typedef uint64_t(*h1)(uint64_t,int64_t);typedef uint64_t(*h2)(int64_t,int64_t);typedef uint64_t(*h3)(uint64_t,uint64_t,uint64_t);
typedef uint64_t(*c0)(unsigned);typedef uint64_t(*c1)(unsigned,int);typedef uint64_t(*c2)(int,int);typedef uint64_t(*c3)(unsigned,unsigned,unsigned);
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t sweep(void*f,struct row*r,size_t count,unsigned group,unsigned reps,int orig,int strict){uint64_t sum=0;
 for(unsigned j=0;j<reps;j++)for(size_t i=0;i<count;i++){struct row*x=r+i;if(x->group!=group||(strict&&!x->defined))continue;uint64_t got;
 if(orig){if(group==0)got=((c0)f)((unsigned)x->a);else if(group==1)got=((c1)f)((unsigned)x->a,(int)x->b);else if(group==2)got=((c2)f)((int)x->a,(int)x->b);else got=((c3)f)((unsigned)x->a,(unsigned)x->b,(unsigned)x->c);}
 else{if(group==0)got=((h0)f)((uint64_t)x->a);else if(group==1)got=((h1)f)((uint64_t)x->a,x->b);else if(group==2)got=((h2)f)(x->a,x->b);else got=((h3)f)((uint64_t)x->a,(uint64_t)x->b,(uint64_t)x->c);}
 assert(got==x->expected);sum+=got+1;}return sum;}
int main(int argc,char**argv){assert(argc==8);unsigned n=atoi(argv[3]),group=atoi(argv[4]),reps=atoi(argv[5]),orig=atoi(argv[6]),strict=atoi(argv[7]);assert(group<4&&reps);FILE*in=fopen(argv[2],"rb");assert(in);struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,in)==n&&fgetc(in)==EOF&&!fclose(in));unsigned count=0;for(unsigned i=0;i<n;i++)if(r[i].group==group&&(!strict||r[i].defined)){r[count++]=r[i];}
 const char*h[]={"native_linux_dhry_func3_supplied_v1","native_linux_dhry_proc6_supplied_v1","native_linux_dhry_proc7_supplied_v1","native_linux_dhry_func1_supplied_v1"},*c[]={"ref_func3","ref_proc6","ref_proc7","ref_func1"};void*l=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(l);void*f=dlsym(l,orig?c[group]:h[group]);assert(f);
 uint64_t check=sweep(f,r,count,group,1,orig,strict),start=ns(),data=sweep(f,r,count,group,reps,orig,strict),end=ns();assert(data==check*reps&&sweep(f,r,count,group,1,orig,strict)==check&&end>start);printf("{\"ns\":%llu,\"calls\":%u,\"prepost_calls\":%u,\"checksum\":%llu}\n",(unsigned long long)(end-start),count*reps,count*2,(unsigned long long)data);free(r);assert(!dlclose(l));return 0;}
