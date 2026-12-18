/* SPDX-License-Identifier: GPL-2.0 */
/* Authored finite fixture. No zero-divisor call is admitted. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_generic_mul_add_div_reference.h"

extern uint64_t native_linux_generic_mul_u64_add_u64_div_u64(uint64_t, uint64_t, uint64_t, uint64_t);
typedef unsigned int uint;
typedef struct { u64 a; u64 b; u64 d; u64 result; uint round_up;} test_params;
static test_params test_values[] = {
/* this contains many edge values followed by a couple random values */
{                0xb,                0x7,                0x3,               0x19, 1 },
{         0xffff0000,         0xffff0000,                0xf, 0x1110eeef00000000, 0 },
{         0xffffffff,         0xffffffff,                0x1, 0xfffffffe00000001, 0 },
{         0xffffffff,         0xffffffff,                0x2, 0x7fffffff00000000, 1 },
{        0x1ffffffff,         0xffffffff,                0x2, 0xfffffffe80000000, 1 },
{        0x1ffffffff,         0xffffffff,                0x3, 0xaaaaaaa9aaaaaaab, 0 },
{        0x1ffffffff,        0x1ffffffff,                0x4, 0xffffffff00000000, 1 },
{ 0xffff000000000000, 0xffff000000000000, 0xffff000000000001, 0xfffeffffffffffff, 1 },
{ 0x3333333333333333, 0x3333333333333333, 0x5555555555555555, 0x1eb851eb851eb851, 1 },
{ 0x7fffffffffffffff,                0x2,                0x3, 0x5555555555555554, 1 },
{ 0xffffffffffffffff,                0x2, 0x8000000000000000,                0x3, 1 },
{ 0xffffffffffffffff,                0x2, 0xc000000000000000,                0x2, 1 },
{ 0xffffffffffffffff, 0x4000000000000004, 0x8000000000000000, 0x8000000000000007, 1 },
{ 0xffffffffffffffff, 0x4000000000000001, 0x8000000000000000, 0x8000000000000001, 1 },
{ 0xffffffffffffffff, 0x8000000000000001, 0xffffffffffffffff, 0x8000000000000001, 0 },
{ 0xfffffffffffffffe, 0x8000000000000001, 0xffffffffffffffff, 0x8000000000000000, 1 },
{ 0xffffffffffffffff, 0x8000000000000001, 0xfffffffffffffffe, 0x8000000000000001, 1 },
{ 0xffffffffffffffff, 0x8000000000000001, 0xfffffffffffffffd, 0x8000000000000002, 1 },
{ 0x7fffffffffffffff, 0xffffffffffffffff, 0xc000000000000000, 0xaaaaaaaaaaaaaaa8, 1 },
{ 0xffffffffffffffff, 0x7fffffffffffffff, 0xa000000000000000, 0xccccccccccccccca, 1 },
{ 0xffffffffffffffff, 0x7fffffffffffffff, 0x9000000000000000, 0xe38e38e38e38e38b, 1 },
{ 0x7fffffffffffffff, 0x7fffffffffffffff, 0x5000000000000000, 0xccccccccccccccc9, 1 },
{ 0xffffffffffffffff, 0xfffffffffffffffe, 0xffffffffffffffff, 0xfffffffffffffffe, 0 },
{ 0xe6102d256d7ea3ae, 0x70a77d0be4c31201, 0xd63ec35ab3220357, 0x78f8bf8cc86c6e18, 1 },
{ 0xf53bae05cb86c6e1, 0x3847b32d2f8d32e0, 0xcfd4f55a647f403c, 0x42687f79d8998d35, 1 },
{ 0x9951c5498f941092, 0x1f8c8bfdf287a251, 0xa3c8dc5f81ea3fe2, 0x1d887cb25900091f, 1 },
{ 0x374fee9daa1bb2bb, 0x0d0bfbff7b8ae3ef, 0xc169337bd42d5179, 0x03bb2dbaffcbb961, 1 },
{ 0xeac0d03ac10eeaf0, 0x89be05dfa162ed9b, 0x92bb1679a41f0e4b, 0xdc5f5cc9e270d216, 1 },
};
_Static_assert(sizeof(test_values) / sizeof(test_values[0]) == 28, "pinned Linux table");
_Static_assert(sizeof(uint) * CHAR_BIT == 32, "Linux unsigned int");
static const uint64_t boundary[] = {
    UINT64_C(0),UINT64_C(1),UINT64_C(2),UINT64_C(0xffffffff),
    UINT64_C(0x100000000),UINT64_C(0x100000001),UINT64_C(0x7fffffffffffffff),
    UINT64_C(0x8000000000000000),UINT64_C(0xfffffffffffffffe),UINT64_MAX
};
static const uint64_t limbs[] = {
    UINT64_C(0),UINT64_C(1),UINT64_C(0x7fffffff),UINT64_C(0x80000000),
    UINT64_C(0xfffffffe),UINT64_C(0xffffffff)
};
static const uint64_t addends[] = {
    UINT64_C(0),UINT64_C(1),UINT64_C(0xffffffff),UINT64_C(0x100000000),UINT64_MAX
};
static uint64_t cases, groups[6], fingerprint = UINT64_C(14695981039346656037);
static void fold(uint64_t x)
{
    for (unsigned k = 0; k < 8; ++k) {
        fingerprint ^= x & UINT64_C(255);
        fingerprint *= UINT64_C(1099511628211);
        x >>= 8;
    }
}
static uint64_t wide_oracle(uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    unsigned __int128 numerator = (unsigned __int128)a * b + c;
    unsigned __int128 quotient = numerator / d;
    return quotient > UINT64_MAX ? UINT64_MAX : (uint64_t)quotient;
}
static uint64_t one(unsigned group, uint64_t a, uint64_t b, uint64_t c, uint64_t d)
{
    if (!d || group >= 6) {
        fputs("fixture domain violation\n", stderr);
        exit(1);
    }
    uint64_t expected = wide_oracle(a, b, c, d);
    uint64_t original = linux_generic_reference_mul_add_div(a, b, c, d);
    uint64_t actual = native_linux_generic_mul_u64_add_u64_div_u64(a, b, c, d);
    if (actual != expected || original != expected) {
        fprintf(stderr, "mismatch case=%" PRIu64 " group=%u a=%016" PRIx64
                " b=%016" PRIx64 " c=%016" PRIx64 " d=%016" PRIx64
                " actual=%016" PRIx64 " linux=%016" PRIx64
                " oracle=%016" PRIx64 "\n",
                cases, group, a, b, c, d, actual, original, expected);
        exit(1);
    }
    printf("CASE %" PRIu64 " %u %016" PRIx64 " %016" PRIx64 " %016" PRIx64
           " %016" PRIx64 " %016" PRIx64 "\n", cases, group, a, b, c, d, actual);
    fold(a); fold(b); fold(c); fold(d); fold(actual);
    ++groups[group]; ++cases;
    return actual;
}
static uint64_t random_state = UINT64_C(0x243f6a8885a308d3);
static uint64_t next_random(void)
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 7;
    random_state ^= random_state << 17;
    return random_state;
}
int main(void)
{
    for (uint64_t a = 0; a < 8; ++a)
        for (uint64_t b = 0; b < 8; ++b)
            for (uint64_t c = 0; c < 8; ++c)
                for (uint64_t d = 1; d <= 8; ++d)
                    one(0, a, b, c, d);
    for (unsigned ai = 0; ai < 10; ++ai)
        for (unsigned bi = 0; bi < 10; ++bi)
            for (unsigned ci = 0; ci < 10; ++ci)
                for (unsigned di = 0; di < 10; ++di)
                    if (boundary[di])
                        one(1, boundary[ai], boundary[bi], boundary[ci], boundary[di]);
    for (unsigned ah = 0; ah < 6; ++ah)
        for (unsigned al = 0; al < 6; ++al)
            for (unsigned bh = 0; bh < 6; ++bh)
                for (unsigned bl = 0; bl < 6; ++bl) {
                    uint64_t a = (limbs[ah] << 32) | limbs[al];
                    uint64_t b = (limbs[bh] << 32) | limbs[bl];
                    for (unsigned ci = 0; ci < 5; ++ci) {
                        uint64_t c = addends[ci];
                        uint64_t hi = (uint64_t)(((unsigned __int128)a * b + c) >> 64);
                        one(2, a, b, c, UINT64_C(1));
                        one(2, a, b, c, UINT64_MAX);
                        if (hi > 0) one(2, a, b, c, hi);
                        if (hi > 1) one(2, a, b, c, hi - 1);
                        if (hi < UINT64_MAX) one(2, a, b, c, hi + 1);
                    }
                }
    const uint64_t quotient_edges[3] = {UINT64_MAX, UINT64_MAX-1, UINT64_MAX-2};
    for (unsigned ai = 0; ai < 3; ++ai)
        for (unsigned di = 0; di < 10; ++di) {
            uint64_t a = quotient_edges[ai], d = boundary[di];
            if (!d) continue;
            const uint64_t edge_addends[4] = {UINT64_C(0),UINT64_C(1),d-1,d};
            for (unsigned ci = 0; ci < 4; ++ci) one(3, a, d, edge_addends[ci], d);
            if (d < UINT64_MAX) one(3, a, d, d+1, d);
            one(3, a, d, UINT64_MAX, d);
        }
    for (unsigned k = 0; k < 4096; ++k) {
        uint64_t a = next_random(), b = next_random(), c = next_random(), r = next_random();
        uint64_t hi = (uint64_t)(((unsigned __int128)a * b + c) >> 64);
        uint64_t d;
        if ((k & 3) == 0) d = r | UINT64_C(1);
        else if ((k & 3) == 1) d = hi < UINT64_MAX ? hi+1 : UINT64_MAX;
        else if ((k & 3) == 2) d = hi ? hi : UINT64_C(1);
        else d = hi > 1 ? hi-1 : UINT64_C(1);
        one(4, a, b, c, d);
    }
    for (unsigned k = 0; k < 28; ++k) {
        const test_params *t = &test_values[k];
        uint64_t floor_result = one(5, t->a, t->b, UINT64_C(0), t->d);
        uint64_t round_result = one(5, t->a, t->b, t->d-1, t->d);
        if (floor_result != t->result || round_result != t->result + t->round_up) {
            fputs("original Linux table mismatch\n", stderr);
            return 1;
        }
    }
    static const uint64_t expected_groups[6] = {UINT64_C(4096),UINT64_C(9000),UINT64_C(30543),UINT64_C(159),UINT64_C(4096),UINT64_C(56)};
    if (cases != UINT64_C(47950) || fingerprint != UINT64_C(0x22376f5678c982aa)) {
        fputs("fixture count or fingerprint mismatch\n", stderr);
        return 1;
    }
    for (unsigned k = 0; k < 6; ++k) if (groups[k] != expected_groups[k]) {
        fputs("fixture group count mismatch\n", stderr);
        return 1;
    }
    printf("{\"schema\":\"heptakernel.linux-generic-mul-add-div-native.v1\","
           "\"status\":\"NATIVE_NUMERIC_PASS\",\"cases\":%" PRIu64
           ",\"hia_calls\":%" PRIu64 ",\"linux_reference_calls\":%" PRIu64
           ",\"wide_oracle_calls\":%" PRIu64 ",\"groups\":[%" PRIu64 ",%" PRIu64
           ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "],"
           "\"fingerprint\":\"%016" PRIx64 "\"}\n",
           cases, cases, cases, cases, groups[0], groups[1], groups[2],
           groups[3], groups[4], groups[5], fingerprint);
    return ferror(stdout) ? 1 : 0;
}
