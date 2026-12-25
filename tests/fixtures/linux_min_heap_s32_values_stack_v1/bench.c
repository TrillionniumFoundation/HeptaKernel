// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#define BAD (UINT64_C(1)<<63)
#define P3(op) extern uint64_t ref_##op(void*,uint64_t,uint64_t,uint64_t);
#define P4(op) extern uint64_t ref_##op(void*,uint64_t,uint64_t,uint64_t,uint64_t);
P3(heapify) P3(pop) P4(push) P4(pop_push) P4(del)
static bool valid(uint64_t e,uint64_t n,uint64_t c,uint64_t m){return c<=8192&&n<=c&&m<=1&&e<=32768&&e>=4*c;}
uint64_t orig_heapify(void*d,uint64_t e,uint64_t n,uint64_t c,uint64_t m){return valid(e,n,c,m)?ref_heapify(d,n,c,m):BAD;}
uint64_t orig_pop(void*d,uint64_t e,uint64_t n,uint64_t c,uint64_t m){return valid(e,n,c,m)&&n?ref_pop(d,n,c,m):BAD;}
uint64_t orig_push(void*d,uint64_t e,uint64_t n,uint64_t c,uint64_t m,uint64_t x){return valid(e,n,c,m)&&n<c&&x<=UINT32_MAX?ref_push(d,n,c,m,x):BAD;}
uint64_t orig_pop_push(void*d,uint64_t e,uint64_t n,uint64_t c,uint64_t m,uint64_t x){return valid(e,n,c,m)&&n&&x<=UINT32_MAX?ref_pop_push(d,n,c,m,x):BAD;}
uint64_t orig_del(void*d,uint64_t e,uint64_t n,uint64_t c,uint64_t m,uint64_t x){return valid(e,n,c,m)&&x<n?ref_del(d,n,c,m,x):BAD;}
typedef uint64_t (*f3)(void*,uint64_t,uint64_t,uint64_t,uint64_t);
typedef uint64_t (*f4)(void*,uint64_t,uint64_t,uint64_t,uint64_t,uint64_t);
struct row {const void*initial,*expected;uint64_t n,cap,mode,arg,result,op;};
uint64_t bench_sweep(void*const*f,const struct row*r,uint64_t count,uint64_t loops){
 uint32_t own[34];uint64_t total=0;
 for(uint64_t k=0;k<loops;k++)for(uint64_t j=0;j<count;j++){
  const struct row*x=r+j;uint64_t e=x->cap*4;own[0]=0xdeadbeef;own[33]=0xdeadbeef;
  memcpy(own+1,x->initial,e);
  uint64_t got=x->op<2?((f3)f[x->op])(own+1,e,x->n,x->cap,x->mode):((f4)f[x->op])(own+1,e,x->n,x->cap,x->mode,x->arg);
  if(got!=x->result||memcmp(own+1,x->expected,e)||own[0]!=0xdeadbeef||own[33]!=0xdeadbeef)return 0;
  total++;
 }
 return total;
}
