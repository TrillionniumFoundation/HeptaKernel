// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
typedef uint64_t (*f1)(uint64_t);
typedef uint64_t (*f2)(uint64_t,uint64_t);
struct row{uint64_t kind,x,n,want;};
static uint64_t stamp(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
int main(int argc,char**argv){assert(argc==6);size_t total=(size_t)strtoull(argv[5],0,10);assert(total);struct row*r=malloc(total*sizeof(*r));assert(r&&fread(r,sizeof(*r),total,stdin)==total&&getchar()==EOF);size_t counts[3]={0},start[3]={0},offset=0;
 for(size_t i=0;i<total;i++){assert(r[i].kind<3&&(!i||r[i].kind>=r[i-1].kind));counts[r[i].kind]++;}for(int m=0;m<3;m++){assert(counts[m]);start[m]=offset;offset+=counts[m];}assert(offset==total);
 void*h[4];f1 parity[4];f2 fns[4];for(int k=0;k<4;k++){h[k]=dlopen(argv[k+1],RTLD_NOW|RTLD_LOCAL);assert(h[k]);parity[k]=(f1)dlsym(h[k],k==3?"parity_value":"native_linux_parity8_value_v1");fns[k]=(f2)dlsym(h[k],k==3?"fns_value":"native_linux_fns64_value_v1");assert(parity[k]&&fns[k]);}
 unsigned perm[24][4],np=0;for(unsigned a=0;a<4;a++)for(unsigned b=0;b<4;b++)for(unsigned c=0;c<4;c++)for(unsigned d=0;d<4;d++)if(a!=b&&a!=c&&a!=d&&b!=c&&b!=d&&c!=d){perm[np][0]=a;perm[np][1]=b;perm[np][2]=c;perm[np++][3]=d;}assert(np==24);uint64_t pre=0;
 for(unsigned m=0;m<3;m++)for(unsigned k=0;k<4;k++)for(size_t i=start[m];i<start[m]+counts[m];i++){uint64_t v=m?fns[k](r[i].x,r[i].n):parity[k](r[i].x);assert(v==r[i].want);pre++;}
 printf("{\"precheck_calls\":%" PRIu64 ",\"samples\":[",pre);unsigned first=1;
 for(unsigned block=0;block<24;block++)for(unsigned z=0;z<3;z++){unsigned m=(z+block)%3;for(unsigned slot=0;slot<4;slot++){unsigned k=perm[(block+m)%24][slot];uint64_t sum=0,t=stamp();
  if(m){f2 f=fns[k];for(size_t i=start[m];i<start[m]+counts[m];i++){uint64_t v=f(r[i].x,r[i].n);assert(v==r[i].want);sum+=v;}}else{f1 f=parity[k];for(size_t i=start[m];i<start[m]+counts[m];i++){uint64_t v=f(r[i].x);assert(v==r[i].want);sum+=v;}}
  uint64_t dt=stamp()-t;printf("%s{\"block\":%u,\"mode\":%u,\"arm\":%u,\"slot\":%u,\"calls\":%zu,\"ns\":%" PRIu64 ",\"checksum\":%" PRIu64 "}",first?"":",",block,m,k,slot,counts[m],dt,sum);first=0;}}
 puts("]}");for(int k=0;k<4;k++)dlclose(h[k]);free(r);return 0;}
