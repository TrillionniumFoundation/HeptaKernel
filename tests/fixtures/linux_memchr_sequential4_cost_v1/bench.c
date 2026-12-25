// SPDX-License-Identifier: GPL-2.0-only
/* Defined anonymous supplied-byte searches only. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#include <time.h>
#include <dlfcn.h>
typedef uint64_t (*fn)(const void*,uint64_t,uint64_t,uint64_t);
struct row {uint64_t len,n,ch,want,ao,kind; unsigned char *a,*ra,*ac;};
static uint64_t now(void){struct timespec t;assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000ULL+(uint64_t)t.tv_nsec;}
static void load(struct row*r){
 assert(fread(r,8,6,stdin)==6&&r->len<=65536&&r->n<=r->len&&r->ao<8&&r->kind<6);
 assert(!posix_memalign((void**)&r->ra,64,r->len+64));
 r->a=r->ra+16+r->ao;memset(r->ra,0xa5,r->len+64);r->ac=malloc(r->len+1);assert(r->ac);
 assert(fread(r->ac,1,r->len,stdin)==r->len);memcpy(r->a,r->ac,r->len);
}
static void check(const struct row*r){
 assert(!memcmp(r->a,r->ac,r->len));
 for(unsigned i=0;i<16+r->ao;i++)assert(r->ra[i]==0xa5);
 for(unsigned i=16+r->ao+r->len;i<r->len+64;i++)assert(r->ra[i]==0xa5);
}
int main(int ac,char**av){
 assert(ac==4);unsigned nr=atoi(av[2]),rounds=atoi(av[3]);assert(nr>0&&rounds>0);
 struct row*r=calloc(nr,sizeof(*r));assert(r);unsigned nc[6]={0},beg[6]={0},at=0;
 for(unsigned i=0;i<nr;i++){load(r+i);if(i)assert(r[i-1].kind<=r[i].kind);nc[r[i].kind]++;}assert(getchar()==EOF);
 for(unsigned i=0;i<6;i++){assert(nc[i]);beg[i]=at;at+=nc[i];}assert(at==nr);
 void*h=dlopen(av[1],RTLD_NOW|RTLD_LOCAL);assert(h);fn f[2]={(fn)dlsym(h,"native_linux_memchr_v1"),(fn)dlsym(h,"native_linux_memchr_inv_v1")};assert(f[0]&&f[1]);
 uint64_t first[6]={0},hot[6]={0},sum[6]={0};
 for(unsigned round=0;round<=rounds;round++){
  for(unsigned j=0;j<6;j++){
   fn g=f[j/3];uint64_t t=now();
   for(unsigned i=beg[j];i<beg[j]+nc[j];i++){uint64_t v=g(r[i].a,r[i].len,r[i].ch,r[i].n);assert(v==r[i].want);sum[j]+=v;}
   uint64_t dt=now()-t;if(round)hot[j]+=dt;else first[j]=dt;
  }
  for(unsigned i=0;i<nr;i++)check(r+i);
 }
 printf("{\"first_ns\":[");for(unsigned j=0;j<6;j++)printf("%s%llu",j?",":"",(unsigned long long)first[j]);
 printf("],\"hot_ns\":[");for(unsigned j=0;j<6;j++)printf("%s%llu",j?",":"",(unsigned long long)hot[j]);
 printf("],\"checksums\":[");for(unsigned j=0;j<6;j++)printf("%s%llu",j?",":"",(unsigned long long)sum[j]);
 printf("],\"rows\":[");for(unsigned j=0;j<6;j++)printf("%s%u",j?",":"",nc[j]);
 printf("],\"checked_calls\":%llu}\n",(unsigned long long)(rounds+1)*nr);
 for(unsigned i=0;i<nr;i++){free(r[i].ra);free(r[i].ac);}free(r);
}
