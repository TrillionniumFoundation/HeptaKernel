// SPDX-License-Identifier: GPL-2.0-only
/* Only supplied numeric test records; never accesses any kernel RNG or entropy. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
typedef uint32_t u32;typedef uint64_t u64;
struct rnd_state {u32 s1,s2,s3,s4;};
struct kunit {unsigned assertions;unsigned failed;};
static unsigned calls;
#define ARRAY_SIZE(a) (sizeof(a)/sizeof((a)[0]))
#define KUNIT_EXPECT_EQ(t,a,b) do {u32 want=(a),got=(b);(t)->assertions++;if(want!=got)(t)->failed++;printf("%08" PRIx32 " %08" PRIx32 "\n",want,got);}while(0)
#include "seed_helper.inc"
extern u32 original_step(struct rnd_state*);
extern void original_seed_state(struct rnd_state*,u64);
#if HOST_NATIVE
extern u64 native_linux_taus113_supplied_step_v1(u64,u64,void*,u64);
extern u64 native_linux_taus113_supplied_seed_v1(u64,void*,u64);
static u32 prandom_u32_state(struct rnd_state *s){
    unsigned char out[16];u64 ab=s->s1|((u64)s->s2<<32),cd=s->s3|((u64)s->s4<<32);
    u64 v=native_linux_taus113_supplied_step_v1(ab,cd,out,16);
    u32 *dst[4]={&s->s1,&s->s2,&s->s3,&s->s4};
    for(unsigned i=0;i<4;i++){u32 x=0;for(unsigned j=0;j<4;j++)x|=(u32)out[4*i+j]<<(8*j);*dst[i]=x;}
    if(v>UINT32_MAX)abort();calls++;return (u32)v;
}
#else
static u32 prandom_u32_state(struct rnd_state *s){calls++;return original_step(s);}
#endif
#include "warmup.inc"
#include "test_bodies.inc"
int main(void){struct kunit t={0};test_prandom_seed_boundary(&t);test_prandom_taus113(&t);
printf("SUMMARY %u %u %u\n",t.assertions,t.failed,calls);return t.failed!=0;}
