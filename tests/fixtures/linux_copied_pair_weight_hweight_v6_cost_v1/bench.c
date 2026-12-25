// SPDX-License-Identifier: GPL-2.0-only
/* Only anonymous scalar words, shared checked user-mode caller. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t(*fn)(uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
struct row{uint64_t mode,a,b,c,d,n,want;};
static uint64_t now(void){struct timespec ts;assert(!clock_gettime(CLOCK_MONOTONIC,&ts));return 1000000000ULL*(uint64_t)ts.tv_sec+(uint64_t)ts.tv_nsec;}
static uint64_t sweep(fn *f,const struct row*r,size_t n){uint64_t z=0;for(size_t i=0;i<n;i++){assert(r[i].mode<=1);uint64_t v=f[r[i].mode](r[i].a,r[i].b,r[i].c,r[i].d,r[i].n);assert(v==r[i].want);z+=v;}return z;}
int main(int argc,char**argv){
 assert(argc==8);size_t n=strtoul(argv[6],0,10);unsigned rounds=strtoul(argv[7],0,10);assert(n&&rounds);
 struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,stdin)==n&&getchar()==EOF);
 fn f[5][2];void*h[5];for(unsigned i=0;i<5;i++){h[i]=dlopen(argv[1+i],RTLD_NOW|RTLD_LOCAL);assert(h[i]);f[i][0]=(fn)dlsym(h[i],i<3?"native_linux_copied_pair_and_weight2_direct_v2":"checked_and_value");f[i][1]=(fn)dlsym(h[i],i<3?"native_linux_copied_pair_andnot_weight2_direct_v2":"checked_andnot_value");assert(f[i][0]&&f[i][1]);}
 uint64_t want=0;size_t refuse=0;for(size_t i=0;i<n;i++){want+=r[i].want;refuse+=r[i].n>128;}assert(refuse==72);
 for(unsigned i=0;i<5;i++)assert(sweep(f[i],r,n)==want);
 /* For five arms use five cyclic rotations of 0,1,4,2,3 and their
  * reverses; each arm in each slot twice, each directed adjacency twice. */
 static const unsigned pat[5]={0,1,4,2,3};
 printf("{\"rows\":%zu,\"refusals\":%zu,\"precheck_calls\":%zu,\"samples\":[",n,refuse,5*n);
 for(unsigned block=0;block<10;block++)for(unsigned slot=0;slot<5;slot++){
   unsigned arm=(pat[block<5?slot:4-slot]+block%5)%5;
   uint64_t t=now(),sum=sweep(f[arm],r,n),first=now()-t;assert(sum==want);
   t=now();for(unsigned k=0;k<rounds;k++)assert(sweep(f[arm],r,n)==want);uint64_t hot=now()-t;
   printf("%s{\"block\":%u,\"slot\":%u,\"arm\":%u,\"first_ns\":%llu,\"hot_ns\":%llu,\"checksum\":%llu,\"calls\":%zu}",(block||slot)?",":"",block,slot,arm,(unsigned long long)first,(unsigned long long)hot,(unsigned long long)sum,n*(rounds+1));
 }
 printf("],\"timed_calls\":%zu}\n",50*n*(rounds+1));free(r);
}
