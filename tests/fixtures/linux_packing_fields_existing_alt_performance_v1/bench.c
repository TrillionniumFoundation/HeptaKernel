// SPDX-License-Identifier: GPL-2.0-only
/* Anonymous synthetic byte values, original defined domain only. */
#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dlfcn.h>
#include <assert.h>
typedef uint64_t (*fn)(void*,uint64_t,void*,uint64_t,uint64_t,uint64_t);
typedef uint64_t (*pkfn)(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
typedef uint64_t (*ffn)(void*,uint64_t,void*,uint64_t,void*,uint64_t);
struct row { uint64_t n,s,e,q,v,vn,tn; uint8_t initial[4096],want[4096],values[128],uninitial[128],unwant[128],table[520]; };
static uint64_t ns(void){struct timespec t; assert(!clock_gettime(CLOCK_MONOTONIC,&t));return (uint64_t)t.tv_sec*1000000000+t.tv_nsec;}
int main(int argc,char**argv){
 assert(argc==5); unsigned type=atoi(argv[2]),nr=atoi(argv[3]),rounds=atoi(argv[4]);assert(type<2&&nr>0&&rounds>0);
 struct row *r=calloc(nr,sizeof(*r));assert(r&&fread(r,sizeof(*r),nr,stdin)==nr&&getchar()==EOF);
 void*h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(h);
 pkfn pk=(pkfn)dlsym(h,"native_linux_pack_u64_values_v1");fn up=(fn)dlsym(h,"native_linux_unpack_u64_values_v1");
 ffn fp=(ffn)dlsym(h,"native_linux_pack_fields_values_v1"),fu=(ffn)dlsym(h,"native_linux_unpack_fields_values_v1");assert(pk&&up&&fp&&fu);
 uint8_t p[4096],v[128],d[520]; uint64_t a=0,b=0,sum=0;
 for(unsigned round=0;round<=rounds;round++){
  uint64_t t=ns();
  for(unsigned i=0;i<nr;i++){struct row*x=r+i;assert(x->n<=4096&&x->vn<=128&&x->tn<=520);
   memcpy(p,x->initial,x->n);memcpy(v,x->uninitial,x->vn);memcpy(d,x->table,x->tn);
   if(type){assert(!fp(p,x->n,x->values,x->vn,d,x->tn));}
   else{assert(!pk(p,x->n,x->v,x->s,x->e,x->q));}
   assert(!memcmp(p,x->want,x->n));
   if(type){assert(!fu(p,x->n,v,x->vn,d,x->tn));}
   else{assert(!up(p,x->n,v,x->vn,(x->s<<32)|x->e,x->q));}
   assert(!memcmp(p,x->want,x->n)&&!memcmp(v,x->unwant,x->vn)&&!memcmp(d,x->table,x->tn));sum+=p[x->n-1]+v[x->vn-1];
  }
  uint64_t dt=ns()-t;if(!round)a=dt;else b+=dt;
 }
 printf("{\"first_ns\":%llu,\"hot_ns\":%llu,\"checked_calls\":%llu,\"checksum\":%llu}\n",(unsigned long long)a,(unsigned long long)b,(unsigned long long)(rounds+1)*nr*2,(unsigned long long)sum);free(r);
}
