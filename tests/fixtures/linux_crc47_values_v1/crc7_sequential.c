// SPDX-License-Identifier: GPL-2.0-only
/* Only original public KUnit sequential numerical loop, not IRQ/kernel/benchmark. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
typedef uint8_t u8;typedef uint32_t u32;typedef uint64_t u64;
#define CRC_KUNIT_SEED 42
#define CRC_KUNIT_MAX_LEN 16384
#define CRC_KUNIT_NUM_TEST_ITERS 1000
#define BITS_PER_BYTE 8
#define min(a,b) ((a)<(b)?(a):(b))
struct rnd_state{u32 s1,s2,s3,s4;};
static struct rnd_state rng;
static u8*test_buffer;static size_t test_buflen;
struct kunit{unsigned assertions;unsigned failures;};
#define KUNIT_EXPECT_EQ_MSG(t,a,b,fmt,len,offset) do {u64 w=(a),g=(b);(t)->assertions++;if(w!=g)(t)->failures++;printf("%llu %zu %zu %llu %llu\n",(unsigned long long)init_crc,(size_t)len,(size_t)offset,(unsigned long long)w,(unsigned long long)g);}while(0)
static void put_word(u32 v,void*p){memcpy(p,&v,4);}
#define put_unaligned(v,p) put_word((v),(p))
#include "prng.inc"
#include "types.inc"
#if HOST_NATIVE
extern u64 native_linux_crc7_be_supplied_values_v1(const void*,u64,u64);
static u8 crc7_be(u8 crc,const u8*p,size_t n){u64 v=native_linux_crc7_be_supplied_values_v1(p,n,crc);if(v>255)abort();return (u8)v;}
#else
#include "crc7.inc"
#endif
#include "sequential.inc"
int main(void){test_buflen=CRC_KUNIT_MAX_LEN;long page=sysconf(_SC_PAGESIZE);if(page!=4096)return 1;
 u8*p=mmap(NULL,test_buflen+page,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(p==MAP_FAILED||mprotect(p,test_buflen,PROT_READ|PROT_WRITE))return 2;test_buffer=p;
 prandom_seed_state(&rng,CRC_KUNIT_SEED);prandom_bytes_state(&rng,test_buffer,test_buflen);
 struct kunit t={0};crc7_be_test(&t);printf("SUMMARY %u %u\n",t.assertions,t.failures);
 if(munmap(p,test_buflen+page))return 3;return t.failures!=0;
}
