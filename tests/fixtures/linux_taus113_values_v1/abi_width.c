// SPDX-License-Identifier: GPL-2.0-only
/* Standalone original deterministic value tests on true LP64/ILP32 C ABIs. */
typedef unsigned char u8;typedef unsigned int u32;typedef unsigned long long u64;
typedef __SIZE_TYPE__ usize;
struct rnd_state {u32 s1,s2,s3,s4;};
struct kunit {unsigned assertions;unsigned failed;};
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
static u8 transcript[900000];static usize length;static unsigned calls;
static void emit(u32 x){for(unsigned j=0;j<4;j++)transcript[length++]=(u8)(x>>(8*j));}
#define KUNIT_EXPECT_EQ(t,a,b) do {u32 want=(a),got=(b);(t)->assertions++;if(want!=got)(t)->failed++;emit(want);emit(got);}while(0)
#include "seed_helper.inc"
#include "original_step.inc"
static u32 prandom_u32_state(struct rnd_state *s){calls++;return original_step(s);}
#include "warmup.inc"
#include "seed_body.inc"
#include "test_bodies.inc"
#include "input_rows.inc"
static void compute(void){
    struct kunit t={0};test_prandom_seed_boundary(&t);test_prandom_taus113(&t);
    emit(t.assertions);emit(t.failed);emit(calls);
    for(usize i=0;i<ARRAY_SIZE(step_rows);i++){struct rnd_state s={step_rows[i][0],step_rows[i][1],step_rows[i][2],step_rows[i][3]};u32 v=original_step(&s);emit(v);emit(s.s1);emit(s.s2);emit(s.s3);emit(s.s4);}
    for(usize i=0;i<ARRAY_SIZE(seed_rows);i++){struct rnd_state s;prandom_seed_state(&s,seed_rows[i]);emit(s.s1);emit(s.s2);emit(s.s3);emit(s.s4);}
}
#if __SIZEOF_POINTER__ == 4
static int write_bytes(const void *p,unsigned n){int r;__asm__ volatile("int $0x80":"=a"(r):"0"(4),"b"(1),"c"(p),"d"(n):"memory");return r;}
__attribute__((noreturn)) void _start(void){compute();usize n=length;u8*p=transcript;while(n){int r=write_bytes(p,n);if(r<=0)break;p+=r;n-=r;}__asm__ volatile("int $0x80"::"a"(1),"b"(n?2:0):"memory");__builtin_unreachable();}
#else
#include <stdio.h>
int main(void){compute();return fwrite(transcript,1,length,stdout)!=length;}
#endif
