/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
struct row {int64_t a,b,c;uint64_t expected,group,defined;};
typedef uint64_t(*h0)(uint64_t);typedef uint64_t(*h1)(uint64_t,int64_t);typedef uint64_t(*h2)(int64_t,int64_t);typedef uint64_t(*h3)(uint64_t,uint64_t,uint64_t);
typedef uint64_t(*c0)(unsigned);typedef uint64_t(*c1)(unsigned,int);typedef uint64_t(*c2)(int,int);typedef uint64_t(*c3)(unsigned,unsigned,unsigned);
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t sweep(void*f,struct row*r,size_t count,unsigned g,unsigned reps,int orig,int strict){
 uint64_t sum=0;
 for(unsigned j=0;j<reps;j++)for(size_t i=0;i<count;i++){struct row*x=r+i;assert(x->group==g);if(strict&&!x->defined)continue;uint64_t got;
  if(orig){if(g==0)got=((c0)f)((unsigned)x->a);else if(g==1)got=((c1)f)((unsigned)x->a,(int)x->b);else if(g==2)got=((c2)f)((int)x->a,(int)x->b);else got=((c3)f)((unsigned)x->a,(unsigned)x->b,(unsigned)x->c);}
  else {if(g==0)got=((h0)f)((uint64_t)x->a);else if(g==1)got=((h1)f)((uint64_t)x->a,x->b);else if(g==2)got=((h2)f)(x->a,x->b);else got=((h3)f)((uint64_t)x->a,(uint64_t)x->b,(uint64_t)x->c);}
  assert(got==x->expected);sum+=got+1;
 }return sum;
}
int main(int argc,char**argv){
 assert(argc==7);const unsigned n=75220;struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,stdin)==n&&fgetc(stdin)==EOF);
 const char *names[]={"old","packed","C0","C2","CU","CUB"}, *h[]={"native_linux_dhry_func3_supplied_v1","native_linux_dhry_proc6_supplied_v1","native_linux_dhry_proc7_supplied_v1","native_linux_dhry_func1_supplied_v1"}, *c[]={"ref_func3","ref_proc6","ref_proc7","ref_func1"};
 void*l[6];for(unsigned i=0;i<6;i++){l[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);assert(l[i]);}
 unsigned counts[4]={0},defined[4]={0};for(unsigned i=0;i<n;i++){assert(r[i].group<4);counts[r[i].group]++;defined[r[i].group]+=!!r[i].defined;}
 unsigned start=0;const unsigned repetitions[]={8192,64,32,4};
 for(unsigned g=0;g<4;g++){unsigned count=counts[g];assert(count);struct row*rows=r+start;for(unsigned k=0;k<count;k++)assert(rows[k].group==g);start+=count;
  void*f[6];uint64_t pre[6];
  for(unsigned i=0;i<6;i++){f[i]=dlsym(l[i],i<2?h[g]:c[g]);assert(f[i]);pre[i]=sweep(f[i],rows,count,g,1,i>=2,i==5);
    printf("{\"kind\":\"check\",\"group\":%u,\"name\":\"%s\",\"calls\":%u,\"checksum\":%llu}\n",g,names[i],i==5?defined[g]:count,(unsigned long long)pre[i]);}
  for(unsigned pair=0;pair<6;pair++){unsigned order[]={0,1,3,3,1,0};if(pair%2){order[0]=3;order[2]=0;order[3]=0;order[5]=3;}
   for(unsigned j=0;j<6;j++){unsigned i=order[j],reps=repetitions[g];assert(sweep(f[i],rows,count,g,1,i>=2,0)==pre[i]);uint64_t t0=ns(),got=sweep(f[i],rows,count,g,reps,i>=2,0),t1=ns();assert(t1>t0&&got==pre[i]*reps&&sweep(f[i],rows,count,g,1,i>=2,0)==pre[i]);
    printf("{\"kind\":\"timed\",\"group\":%u,\"pair\":%u,\"name\":\"%s\",\"calls\":%u,\"prepost_calls\":%u,\"ns\":%llu,\"checksum\":%llu}\n",g,pair,names[i],count*reps,2*count,(unsigned long long)(t1-t0),(unsigned long long)got);}
  }
 }
 assert(start==n);for(unsigned i=0;i<6;i++)assert(!dlclose(l[i]));free(r);return 0;
}
