/* SPDX-License-Identifier: GPL-2.0 */
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_time_reference.h"

_Static_assert(sizeof(unsigned long) == 8 && ULONG_MAX == UINT64_MAX, "LP64 unsigned long");
_Static_assert(sizeof(__u64) == 8 && sizeof(__s64) == 8, "64-bit Linux fixture types");
_Static_assert((__s64)UINT64_MAX == -1, "pinned two's-complement signed conversion");

extern uint64_t native_linux_time_after(uint64_t, uint64_t);
extern uint64_t native_linux_time_before(uint64_t, uint64_t);
extern uint64_t native_linux_time_after_eq(uint64_t, uint64_t);
extern uint64_t native_linux_time_before_eq(uint64_t, uint64_t);
extern uint64_t native_linux_time_in_range(uint64_t, uint64_t, uint64_t);
extern uint64_t native_linux_time_in_range_open(uint64_t, uint64_t, uint64_t);
extern uint64_t native_linux_time_after64(uint64_t, uint64_t);
extern uint64_t native_linux_time_before64(uint64_t, uint64_t);
extern uint64_t native_linux_time_after_eq64(uint64_t, uint64_t);
extern uint64_t native_linux_time_before_eq64(uint64_t, uint64_t);
extern uint64_t native_linux_time_in_range64(uint64_t, uint64_t, uint64_t);

static uint64_t attempts, pair_cases, range_cases, true_results, false_results;
static const uint64_t half = UINT64_C(0x8000000000000000);
static const uint64_t points[32] = {
    UINT64_C(0),
    UINT64_C(1),
    UINT64_C(2),
    UINT64_C(3),
    UINT64_C(7),
    UINT64_C(8),
    UINT64_C(15),
    UINT64_C(16),
    UINT64_C(31),
    UINT64_C(32),
    UINT64_C(63),
    UINT64_C(64),
    UINT64_C(127),
    UINT64_C(128),
    UINT64_C(255),
    UINT64_C(256),
    UINT64_C(65535),
    UINT64_C(65536),
    UINT64_C(0x7fffffff),
    UINT64_C(0x80000000),
    UINT64_C(0xffffffff),
    UINT64_C(0x100000000),
    UINT64_C(0x7ffffffffffffffd),
    UINT64_C(0x7ffffffffffffffe),
    UINT64_C(0x7fffffffffffffff),
    UINT64_C(0x8000000000000000),
    UINT64_C(0x8000000000000001),
    UINT64_C(0x8000000000000002),
    UINT64_C(0xfffffffffffffffc),
    UINT64_C(0xfffffffffffffffd),
    UINT64_C(0xfffffffffffffffe),
    UINT64_C(0xffffffffffffffff)
};

/* Ordered differences cannot underflow. These cases derive the signed
 * circular ordering from two ordinary unsigned intervals. They do not use
 * the implementation's modular subtraction or sign-bit extraction. */
static unsigned mathematical_after(uint64_t a, uint64_t b) {
    if (a > b) return a - b <= half;
    if (a < b) return b - a >= half;
    return 0;
}
static unsigned mathematical_after_eq(uint64_t a, uint64_t b) {
    if (a >= b) return a - b < half;
    return b - a > half;
}
static void check(const char *name, uint64_t a, uint64_t b, uint64_t c,
                  uint64_t observed, unsigned expected, unsigned upstream) {
    ++attempts;
    if (observed > 1 || observed != expected || observed != upstream) {
        fprintf(stderr, "%s a=%016" PRIx64 " b=%016" PRIx64 " c=%016" PRIx64
                " observed=%" PRIu64 " expected=%u upstream=%u\n",
                name, a, b, c, observed, expected, upstream);
        exit(1);
    }
    if (observed) ++true_results; else ++false_results;
}
static void pair(uint64_t a, uint64_t b) {
    const unsigned long x = (unsigned long)a, y = (unsigned long)b;
    const __u64 x64 = (__u64)a, y64 = (__u64)b;
    const unsigned after = mathematical_after(a,b), before = mathematical_after(b,a);
    const unsigned after_eq = mathematical_after_eq(a,b), before_eq = mathematical_after_eq(b,a);
    ++pair_cases;
    check("time_after", a,b,0, native_linux_time_after(a,b), after, time_after(x,y));
    check("time_before", a,b,0, native_linux_time_before(a,b), before, time_before(x,y));
    check("time_after_eq", a,b,0, native_linux_time_after_eq(a,b), after_eq, time_after_eq(x,y));
    check("time_before_eq", a,b,0, native_linux_time_before_eq(a,b), before_eq, time_before_eq(x,y));
    check("time_after64", a,b,0, native_linux_time_after64(a,b), after, time_after64(x64,y64));
    check("time_before64", a,b,0, native_linux_time_before64(a,b), before, time_before64(x64,y64));
    check("time_after_eq64", a,b,0, native_linux_time_after_eq64(a,b), after_eq, time_after_eq64(x64,y64));
    check("time_before_eq64", a,b,0, native_linux_time_before_eq64(a,b), before_eq, time_before_eq64(x64,y64));
}
static void range(uint64_t a, uint64_t b, uint64_t c) {
    const unsigned long x = (unsigned long)a, y = (unsigned long)b, z = (unsigned long)c;
    const __u64 x64 = (__u64)a, y64 = (__u64)b, z64 = (__u64)c;
    const unsigned closed = mathematical_after_eq(a,b) && mathematical_after_eq(c,a);
    const unsigned open = mathematical_after_eq(a,b) && mathematical_after(c,a);
    ++range_cases;
    check("time_in_range", a,b,c, native_linux_time_in_range(a,b,c), closed, time_in_range(x,y,z));
    check("time_in_range_open", a,b,c, native_linux_time_in_range_open(a,b,c), open, time_in_range_open(x,y,z));
    check("time_in_range64", a,b,c, native_linux_time_in_range64(a,b,c), closed, time_in_range64(x64,y64,z64));
}
static uint64_t random_word(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13; x ^= x >> 7; x ^= x << 17;
    *state = x;
    return x;
}
int main(void) {
    for (unsigned i=0; i<32; ++i)
        for (unsigned j=0; j<32; ++j) {
            pair(points[i],points[j]);
            for (unsigned k=0; k<32; ++k) range(points[i],points[j],points[k]);
        }
    for (unsigned i=0; i<256; ++i)
        for (unsigned j=0; j<256; ++j) {
            const uint64_t a=(uint64_t)i << 56, b=(uint64_t)j << 56;
            pair(a,b);
            pair(a+UINT64_C(0x0123456789abcdef),b+UINT64_C(0x0123456789abcdef));
        }
    const uint64_t offsets[7]={0,1,2,UINT64_C(0x7fffffffffffffff),
                              UINT64_C(0x8000000000000000),UINT64_C(0x8000000000000001),UINT64_MAX};
    const uint64_t spans[8]={0,1,2,7,UINT64_C(0x7fffffffffffffff),
                            UINT64_C(0x8000000000000000),UINT64_C(0x8000000000000001),UINT64_MAX};
    for (unsigned i=0; i<32; ++i) {
        for (unsigned j=0; j<7; ++j) pair(points[i],points[i]+offsets[j]);
        for (unsigned j=0; j<8; ++j) {
            const uint64_t lo=points[i], hi=lo+spans[j];
            const uint64_t around[8]={lo-1,lo,lo+1,hi-1,hi,hi+1,lo+half,hi+half};
            for (unsigned k=0; k<8; ++k) range(around[k],lo,hi);
        }
    }
    uint64_t state=UINT64_C(0xd1b54a32d192ed03);
    for (unsigned i=0; i<32768; ++i) {
        const uint64_t a=random_word(&state), b=random_word(&state), c=random_word(&state);
        pair(a,b); range(a,b,c);
    }
    if (pair_cases != 165088 || range_cases != 67584 || attempts != 1523456 ||
        true_results+false_results != attempts) return 2;
    printf("{\"status\":\"PASS\",\"pair_cases\":%" PRIu64 ",\"range_cases\":%" PRIu64
           ",\"attempts\":%" PRIu64 ",\"true_results\":%" PRIu64 ",\"false_results\":%" PRIu64
           ",\"upstream_macro_comparisons\":%" PRIu64 ",\"independent_math_comparisons\":%" PRIu64
           ",\"public_exports\":11,\"guest_entries\":0}\n",
           pair_cases,range_cases,attempts,true_results,false_results,attempts,attempts);
    return 0;
}
