// SPDX-License-Identifier: GPL-2.0-only
/* Common checked ordinary caller for two copied scalar count modes. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <dlfcn.h>
#include <assert.h>
typedef uint64_t(*fn)(uint64_t);
struct row{uint64_t mode,input,want;};
static uint64_t ns(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return 1000000000ULL*(uint64_t)t.tv_sec+(uint64_t)t.tv_nsec;}
static uint64_t sweep(fn f,const struct row*r,size_t n){uint64_t sum=0;for(size_t i=0;i<n;i++){uint64_t v=f(r[i].input);assert(v==r[i].want);sum+=v;}return sum;}
int main(int argc,char**argv){
 assert(argc==8);size_t n0=strtoul(argv[5],0,10),n1=strtoul(argv[6],0,10),n=n0+n1;unsigned rounds=strtoul(argv[7],0,10);assert(n0&&n1&&rounds);size_t sizes[2]={n0,n1},offset[2]={0,n0};
 struct row*r=calloc(n,sizeof(*r));assert(r&&fread(r,sizeof(*r),n,stdin)==n&&getchar()==EOF);
 uint64_t expected[2]={0};for(size_t i=0;i<n;i++){assert(r[i].mode==(i<n0?0:1));expected[r[i].mode]+=r[i].want;}
 fn f[4][2];for(unsigned i=0;i<4;i++){void*h=dlopen(argv[i+1],RTLD_LOCAL|RTLD_NOW);assert(h);f[i][0]=(fn)dlsym(h,i==3?"original32":"native_linux_count_order32_value_v1");f[i][1]=(fn)dlsym(h,i==3?"original_long":"native_linux_count_order64_value_v1");assert(f[i][0]&&f[i][1]);for(unsigned m=0;m<2;m++)assert(sweep(f[i][m],r+offset[m],sizes[m])==expected[m]);}
 static const unsigned pat[]={0,1,3,2};
 printf("{\"precheck_calls\":%zu,\"samples\":[",4*n);
 unsigned emitted=0;
 for(unsigned block=0;block<8;block++)for(unsigned mi=0;mi<2;mi++){
   unsigned mode=(block+mi)%2;size_t cnt=sizes[mode];const struct row*z=r+offset[mode];
   for(unsigned slot=0;slot<4;slot++){
    unsigned arm=(pat[block<4?slot:3-slot]+block%4)%4;uint64_t start=ns(),sum=sweep(f[arm][mode],z,cnt),first=ns()-start;assert(sum==expected[mode]);start=ns();for(unsigned k=0;k<rounds;k++)assert(sweep(f[arm][mode],z,cnt)==expected[mode]);uint64_t hot=ns()-start;
    printf("%s{\"block\":%u,\"mode\":%u,\"slot\":%u,\"arm\":%u,\"first_ns\":%llu,\"hot_ns\":%llu,\"checksum\":%llu,\"calls\":%zu}",emitted++?",":"",block,mode,slot,arm,(unsigned long long)first,(unsigned long long)hot,(unsigned long long)sum,cnt*(rounds+1));
   }
 }
 printf("],\"timed_calls\":%zu}\n",32*n*(rounds+1));free(r);
}
