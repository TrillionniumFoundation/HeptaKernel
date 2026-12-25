/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <dlfcn.h>
#include <time.h>
struct row{uint64_t mode,v,bits,want;};
typedef uint64_t(*hfn)(uint64_t,uint64_t);
typedef uint64_t(*cfn)(uint64_t,unsigned);
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC_RAW,&t));return(uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
static uint64_t sweep(void*f,int is_c,struct row*r,unsigned n,unsigned reps){uint64_t s=0;for(unsigned q=0;q<reps;q++)for(unsigned i=0;i<n;i++){uint64_t z=is_c?((cfn)f)(r[i].v,(unsigned)r[i].bits):((hfn)f)(r[i].v,r[i].bits);assert(z==r[i].want);s+=z+1;}return s;}
int main(int argc,char**argv){assert(argc==6);enum{N=37440,REP=32};struct row*r=calloc(N,sizeof(*r)),*valid=calloc(N,sizeof(*valid)),*invalid=calloc(N,sizeof(*invalid));assert(r&&valid&&invalid&&fread(r,sizeof(*r),N,stdin)==N&&fgetc(stdin)==EOF);
 const char *names[]={"old","direct","inline","original_C","original_C_UBSan"};void*l[5];for(unsigned i=0;i<5;i++){l[i]=dlopen(argv[i+1],RTLD_NOW|RTLD_LOCAL);assert(l[i]);}
 for(unsigned mode=1;mode<=3;mode+=2){
  unsigned nv=0,ni=0;for(unsigned i=0;i<N;i++)if(r[i].mode==mode){if(r[i].bits>=1&&r[i].bits<=32)valid[nv++]=r[i];else invalid[ni++]=r[i];}assert(nv==8820&&ni==675);
  void*f[5];uint64_t pre[5];for(unsigned i=0;i<5;i++){f[i]=dlsym(l[i],i<3?(mode==1?"native_linux_hash32_slice_value_v1":"native_linux_hash64_32math_slice_value_v1"):(mode==1?"original32":"original64"));assert(f[i]);pre[i]=sweep(f[i],i>=3,valid,nv,1);assert(pre[i]==pre[0]);}
  for(unsigned pair=0;pair<6;pair++){unsigned order[]={0,1,2,3,4,4,3,2,1,0};for(unsigned j=0;j<10;j++){unsigned i=pair%2?4-order[j]:order[j];assert(sweep(f[i],i>=3,valid,nv,1)==pre[i]);uint64_t s=ns(),sum=sweep(f[i],i>=3,valid,nv,REP),e=ns();assert(e>s&&sum==pre[i]*REP&&sweep(f[i],i>=3,valid,nv,1)==pre[i]);printf("{\"mode\":%u,\"scope\":\"defined\",\"pair\":%u,\"name\":\"%s\",\"ns\":%llu,\"calls\":%u,\"prepost_calls\":%u,\"checksum\":%llu}\n",mode,pair,names[i],(unsigned long long)(e-s),nv*REP,2*nv,(unsigned long long)sum);}}
  uint64_t pr=sweep(f[0],0,invalid,ni,1);assert(pr==sweep(f[1],0,invalid,ni,1)&&pr==sweep(f[2],0,invalid,ni,1));
  for(unsigned pair=0;pair<6;pair++){unsigned order[]={0,1,2,2,1,0};for(unsigned j=0;j<6;j++){unsigned i=pair%2?2-order[j]:order[j];assert(sweep(f[i],0,invalid,ni,1)==pr);uint64_t s=ns(),sum=sweep(f[i],0,invalid,ni,REP),e=ns();assert(e>s&&sum==pr*REP&&sweep(f[i],0,invalid,ni,1)==pr);printf("{\"mode\":%u,\"scope\":\"adapter_refusal\",\"pair\":%u,\"name\":\"%s\",\"ns\":%llu,\"calls\":%u,\"prepost_calls\":%u,\"checksum\":%llu}\n",mode,pair,names[i],(unsigned long long)(e-s),ni*REP,2*ni,(unsigned long long)sum);}}
 }
 for(unsigned i=0;i<5;i++)assert(!dlclose(l[i]));free(r);free(valid);free(invalid);return 0;
}
