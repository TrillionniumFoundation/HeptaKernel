// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
typedef uint64_t (*fn)(uint64_t);
struct row{uint64_t mode,x,want;};
static uint64_t ts(void){struct timespec t;assert(clock_gettime(CLOCK_MONOTONIC_RAW,&t)==0);return (uint64_t)t.tv_sec*1000000000+(uint64_t)t.tv_nsec;}
int main(int argc,char**argv){
 assert(argc==6);size_t count[2]={(size_t)strtoull(argv[4],0,10),(size_t)strtoull(argv[5],0,10)};assert(count[0]&&count[1]);size_t total=count[0]+count[1];struct row*r=calloc(total,sizeof(*r));assert(r&&fread(r,sizeof(*r),total,stdin)==total&&getchar()==EOF);for(size_t i=0;i<total;i++)assert(r[i].mode==(i<count[0]?0U:1U));
 const char*names[2]={"native_linux_hweight8_value_v1","native_linux_hweight16_value_v1"};const char*cnames[2]={"software_0","software_1"};fn f[3][2];void*h[3];for(int k=0;k<3;k++){h[k]=dlopen(argv[k+1],RTLD_NOW|RTLD_LOCAL);assert(h[k]);for(int m=0;m<2;m++){f[k][m]=(fn)dlsym(h[k],k==2?cnames[m]:names[m]);assert(f[k][m]);}}
 const unsigned perm[6][3]={{0,1,2},{1,2,0},{2,0,1},{2,1,0},{1,0,2},{0,2,1}};const size_t repeats[2]={20,1};uint64_t pre=0;
 for(int m=0;m<2;m++){size_t start=m?count[0]:0;for(int k=0;k<3;k++)for(size_t i=start;i<start+count[m];i++){uint64_t v=f[k][m](r[i].x);assert(v==r[i].want);pre++;}}
 printf("{\"precheck_calls\":%" PRIu64 ",\"samples\":[",pre);int first=1;
 for(unsigned block=0;block<24;block++){
   for(unsigned z=0;z<2;z++){unsigned m=(z+block)%2;size_t start=m?count[0]:0;
     for(unsigned slot=0;slot<3;slot++){unsigned k=perm[(block+m)%6][slot];fn g=f[k][m];uint64_t sum=0,begin=ts();
       for(size_t rd=0;rd<repeats[m];rd++)for(size_t i=start;i<start+count[m];i++){uint64_t v=g(r[i].x);assert(v==r[i].want);sum+=v;}
       uint64_t dt=ts()-begin;printf("%s{\"block\":%u,\"mode\":%u,\"arm\":%u,\"slot\":%u,\"calls\":%zu,\"ns\":%" PRIu64 ",\"checksum\":%" PRIu64 "}",first?"":",",block,m,k,slot,repeats[m]*count[m],dt,sum);first=0;
     }
   }
 }
 puts("]}");for(int k=0;k<3;k++)dlclose(h[k]);free(r);return 0;
}
