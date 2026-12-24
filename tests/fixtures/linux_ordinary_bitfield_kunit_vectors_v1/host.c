/* SPDX-License-Identifier: GPL-2.0+ */
/* Host-only, literal copied numeric patterns, no field/register access. */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <dlfcn.h>
#include <assert.h>
#include <limits.h>
typedef uint8_t u8;typedef uint16_t u16;typedef uint32_t u32;typedef unsigned long long u64;
typedef u8 __u8;typedef u16 __u16;typedef u32 __u32;typedef u64 __u64;
typedef u16 __le16;typedef u32 __le32;typedef u64 __le64;typedef u16 __be16;typedef u32 __be32;typedef u64 __be64;
_Static_assert(sizeof(unsigned long)*CHAR_BIT==64,"LP64");
#define BITS_PER_LONG 64
#define __force
#define __init
#define __must_check
#undef __always_inline
#define __always_inline inline __attribute__((always_inline))
#define __compiletime_error(msg) __attribute__((error(msg)))
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#include "constant.inc"
#include "fallback.inc"
#include "public.inc"
#include "little.inc"
#define cpu_to_le16(x) __cpu_to_le16(x)
#define cpu_to_be16(x) __cpu_to_be16(x)
#define cpu_to_le32(x) __cpu_to_le32(x)
#define cpu_to_be32(x) __cpu_to_be32(x)
#define cpu_to_le64(x) __cpu_to_le64(x)
#define cpu_to_be64(x) __cpu_to_be64(x)
#define le16_to_cpu(x) __le16_to_cpu(x)
#define be16_to_cpu(x) __be16_to_cpu(x)
#define le32_to_cpu(x) __le32_to_cpu(x)
#define be32_to_cpu(x) __be32_to_cpu(x)
#define le64_to_cpu(x) __le64_to_cpu(x)
#define be64_to_cpu(x) __be64_to_cpu(x)
struct kunit {uint64_t asserts,failures;};
static void consume(const char*fmt,...){(void)fmt;}
#define KUNIT_ASSERT_FALSE(t,c) do { (t)->asserts++; if(c){(t)->failures++;return;} } while(0)
#define KUNIT_ASSERT_FALSE_MSG(t,c,...) do { if(0)consume(__VA_ARGS__); KUNIT_ASSERT_FALSE(t,c); } while(0)
#ifdef ORIGINAL
#include "original_encode_get.inc"
#include "original_hweight32.inc"
#include "tests/linux_reference/gcd_locked/include/asm-generic/bitops/__ffs.h"
#define hweight32(x) __sw_hweight32((u32)(x))
#define __ffs64(x) generic___ffs((unsigned long)(x))
#else
typedef uint64_t(*field_op)(uint64_t,uint64_t,uint64_t);
typedef uint64_t(*endian_op)(uint64_t,uint64_t,uint64_t,uint64_t);
typedef uint64_t(*single_op)(uint64_t);
static field_op prep,get;static endian_op convert[3];static single_op hw,ffs64;
static uint64_t calls[5];
static uint64_t encode(uint64_t v,uint64_t mask){assert(mask);calls[0]++;return prep(mask,v,1);}
static uint64_t decode(uint64_t v,uint64_t mask){assert(mask);calls[1]++;return get(mask,v,1);}
static uint64_t conv(unsigned width,uint64_t v,unsigned target){assert(width<3&&target<2);calls[2]++;
#ifdef WRONG_ENDIAN_ROUTE
    target=0;
#endif
    return convert[width](v,0,target,1);
}
#define MAKE_NUM(n) static u##n u##n##_encode_bits(u##n v,u##n m){return (u##n)encode(v,m);} static u##n u##n##_get_bits(u##n v,u##n m){return (u##n)decode(v,m);}
#define MAKE_ORDER(n,i,t,target) static __##t##n t##n##_encode_bits(u##n v,u##n m){return (__##t##n)conv(i,encode(v,m),target);} static u##n t##n##_get_bits(__##t##n v,u##n m){return (u##n)decode(conv(i,v,target),m);}
MAKE_NUM(8)
MAKE_NUM(16) MAKE_ORDER(16,0,le,0) MAKE_ORDER(16,0,be,1)
MAKE_NUM(32) MAKE_ORDER(32,1,le,0) MAKE_ORDER(32,1,be,1)
MAKE_NUM(64) MAKE_ORDER(64,2,le,0) MAKE_ORDER(64,2,be,1)
/* Original constants/check-side CPU conversions remain independent C above. */
static unsigned hweight32_copied(u32 v){calls[3]++;uint64_t x=hw(v);assert(x<=7);return (unsigned)x;}
static unsigned ffs64_copied(u64 v){assert(v);calls[4]++;uint64_t x=ffs64(v);assert(x<64);return (unsigned)x;}
#define hweight32(x) hweight32_copied((u32)(x))
#define __ffs64(x) ffs64_copied((u64)(x))
#endif
#ifdef ALTERED_EXPECTATION
#include "mutant.inc"
#else
#include "numeric_body.inc"
#endif
#if defined(ORIGINAL) && defined(TEST_BITFIELD_COMPILE)
#include "compile_negative.inc"
#endif
int main(int argc,char **argv){
#ifdef ORIGINAL
    (void)argv;assert(argc==1);
#else
    assert(argc==2);void*lib=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);assert(lib);
    prep=(field_op)dlsym(lib,"native_linux_dynamic_field_prep_value_v1");get=(field_op)dlsym(lib,"native_linux_dynamic_field_get_value_v1");
    convert[0]=(endian_op)dlsym(lib,"native_linux_copied_byteorder16_value_v1");convert[1]=(endian_op)dlsym(lib,"native_linux_copied_byteorder32_value_v1");convert[2]=(endian_op)dlsym(lib,"native_linux_copied_byteorder64_value_v1");
    hw=(single_op)dlsym(lib,"native_linux_hweight32_value_v1");ffs64=(single_op)dlsym(lib,"native_linux_ffs64_nonzero_v1");
    assert(prep&&get&&convert[0]&&convert[1]&&convert[2]&&hw&&ffs64);
#endif
    struct kunit c={0},v={0};
#if defined(ORIGINAL) && defined(TEST_BITFIELD_COMPILE)
    test_bitfields_compile(&c);
#endif
    test_bitfields_constants(&c);test_bitfields_variables(&v);
    printf("{\"constants\":{\"assertions\":%llu,\"failures\":%llu},\"variables\":{\"assertions\":%llu,\"failures\":%llu}",(unsigned long long)c.asserts,(unsigned long long)c.failures,(unsigned long long)v.asserts,(unsigned long long)v.failures);
#ifndef ORIGINAL
    printf(",\"native_calls\":[%llu,%llu,%llu,%llu,%llu]",(unsigned long long)calls[0],(unsigned long long)calls[1],(unsigned long long)calls[2],(unsigned long long)calls[3],(unsigned long long)calls[4]);assert(!dlclose(lib));
#endif
    printf("}\n");return c.failures||v.failures?1:0;
}
