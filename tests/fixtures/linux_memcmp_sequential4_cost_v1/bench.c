// SPDX-License-Identifier: GPL-2.0-only
/* Only defined anonymous copied-byte values, same ordinary caller for all variants. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t (*fn)(const void*,uint64_t,const void*,uint64_t,uint64_t);
struct row {uint64_t al,bl,n,want,ao,bo,kind; unsigned char *a,*b,*ra,*rb,*ac,*bc;};
static uint64_t now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;}
static void load(struct row*r){
 assert(fread(r,8,7,stdin)==7 && r->al<=65536 && r->bl<=65536 && r->n<=r->al && r->n<=r->bl && r->ao<8 && r->bo<8 && r->kind<3);
 assert(!posix_memalign((void**)&r->ra,64,r->al+64) && !posix_memalign((void**)&r->rb,64,r->bl+64));
 r->a=r->ra+16+r->ao;r->b=r->rb+16+r->bo;
 memset(r->ra,0xa5,r->al+64);memset(r->rb,0xa5,r->bl+64);
 r->ac=malloc(r->al+1);r->bc=malloc(r->bl+1);assert(r->ac&&r->bc);
 assert(fread(r->ac,1,r->al,stdin)==r->al&&fread(r->bc,1,r->bl,stdin)==r->bl);
 memcpy(r->a,r->ac,r->al);memcpy(r->b,r->bc,r->bl);
}
static void check(const struct row*r){
 assert(!memcmp(r->a,r->ac,r->al)&&!memcmp(r->b,r->bc,r->bl));
 for(unsigned i=0;i<16+r->ao;i++)assert(r->ra[i]==0xa5);
 for(unsigned i=0;i<16+r->bo;i++)assert(r->rb[i]==0xa5);
 for(unsigned i=16+r->ao+r->al;i<r->al+64;i++)assert(r->ra[i]==0xa5);
 for(unsigned i=16+r->bo+r->bl;i<r->bl+64;i++)assert(r->rb[i]==0xa5);
}
int main(int ac,char**av){
 assert(ac==4);unsigned nr=atoi(av[2]),rounds=atoi(av[3]);assert(nr>0&&rounds>0);
 struct row*r=calloc(nr,sizeof(*r));assert(r);
 unsigned nc[3]={0};for(unsigned i=0;i<nr;i++){load(r+i);nc[r[i].kind]++;}assert(getchar()==EOF);
 void *h=dlopen(av[1],RTLD_NOW|RTLD_LOCAL);assert(h);fn f=(fn)dlsym(h,"native_linux_memcmp_v1");assert(f);
 uint64_t first[3]={0},hot[3]={0},sum[3]={0};
 for(unsigned round=0;round<=rounds;round++){
  for(unsigned j=0;j<3;j++){
   uint64_t t=now();
   for(unsigned i=0;i<nr;i++)if(r[i].kind==j){
    uint64_t v=f(r[i].a,r[i].al,r[i].b,r[i].bl,r[i].n);assert(v==r[i].want);sum[j]+=v;
   }
   uint64_t dt=now()-t;if(round)hot[j]+=dt;else first[j]=dt;
  }
  for(unsigned i=0;i<nr;i++)check(r+i);
 }
 printf("{\"first_ns\":[%llu,%llu,%llu],\"hot_ns\":[%llu,%llu,%llu],\"checksums\":[%llu,%llu,%llu],\"rows\":[%u,%u,%u],\"checked_calls\":%llu}\n",(unsigned long long)first[0],(unsigned long long)first[1],(unsigned long long)first[2],(unsigned long long)hot[0],(unsigned long long)hot[1],(unsigned long long)hot[2],(unsigned long long)sum[0],(unsigned long long)sum[1],(unsigned long long)sum[2],nc[0],nc[1],nc[2],(unsigned long long)(rounds+1)*nr);
 for(unsigned i=0;i<nr;i++){free(r[i].ra);free(r[i].rb);free(r[i].ac);free(r[i].bc);}free(r);
}
