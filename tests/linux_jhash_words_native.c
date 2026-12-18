/* Fixed-word Linux jhash finite native qualification.
 * Reference: Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
 * Candidate functions are linked HIA machine-code exports, not C definitions.
 */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_jhash_words_reference.h"

/* Deliberately observe the entire machine return carrier. The HIA logical
 * result is u32, with the admitted x86-64 export zero-extending it in RAX.
 * The u64 observer detects accidental nonzero high bits as a separate ABI
 * obligation; the Linux C references below retain their original u32 type.
 */
extern uint64_t native_linux_jhash_3words(uint32_t a, uint32_t b,
                                        uint32_t c, uint32_t seed);
extern uint64_t native_linux_jhash_2words(uint32_t a, uint32_t b,
                                        uint32_t seed);
extern uint64_t native_linux_jhash_1word(uint32_t a, uint32_t seed);

static uint64_t vectors, hia_returns, fixed_calls, array_calls, oracle_checks;
static uint64_t fingerprint = UINT64_C(0xcbf29ce484222325);
static uint32_t rng_state = UINT32_C(0x6d2b79f5);

/* Independent arithmetic representation: ripple carry, complement subtraction,
 * and explicit bit-position permutation; no Linux rotate/final macro here.
 */
static uint32_t oracle_add(uint32_t a, uint32_t b)
{
    while (b != 0) {
        uint32_t carry = (a & b) << 1;
        a ^= b;
        b = carry;
    }
    return a;
}

static uint32_t oracle_sub(uint32_t a, uint32_t b)
{
    return oracle_add(a, oracle_add(~b, UINT32_C(1)));
}

static uint32_t oracle_rotate(uint32_t x, unsigned shift)
{
    uint32_t result = 0;
    for (unsigned bit = 0; bit < 32; ++bit) {
        unsigned target = (bit + shift) & 31u;
        result |= ((x >> bit) & UINT32_C(1)) << target;
    }
    return result;
}

static uint32_t oracle_final(uint32_t a, uint32_t b, uint32_t c,
                             unsigned first_rotation)
{
    c = oracle_sub(c ^ b, oracle_rotate(b, first_rotation));
    a = oracle_sub(a ^ c, oracle_rotate(c, 11));
    b = oracle_sub(b ^ a, oracle_rotate(a, 25));
    c = oracle_sub(c ^ b, oracle_rotate(b, 16));
    a = oracle_sub(a ^ c, oracle_rotate(c, 4));
    b = oracle_sub(b ^ a, oracle_rotate(a, 14));
    c = oracle_sub(c ^ b, oracle_rotate(b, 24));
    return c;
}

static uint32_t oracle_hash(unsigned n, uint32_t a, uint32_t b,
                            uint32_t c, uint32_t seed)
{
    uint32_t initial = oracle_add(oracle_add(UINT32_C(0xdeadbeef), seed),
                                  (uint32_t)(4u * n));
    return oracle_final(oracle_add(a, initial),
                        oracle_add(n >= 2 ? b : 0, initial),
                        oracle_add(n == 3 ? c : 0, initial), 14);
}

static void fold(uint64_t value)
{
    fingerprint = (fingerprint ^ value) * UINT64_C(0x100000001b3);
}

static void fail(unsigned n, uint32_t a, uint32_t b, uint32_t c,
                 uint32_t seed, uint64_t actual, uint32_t fixed,
                 uint32_t array, uint32_t oracle)
{
    fprintf(stderr, "FAIL vector=%" PRIu64 " n=%u a=%08" PRIx32
            " b=%08" PRIx32 " c=%08" PRIx32 " seed=%08" PRIx32
            " actual=%016" PRIx64 " fixed=%08" PRIx32
            " array=%08" PRIx32 " oracle=%08" PRIx32 "\n",
            vectors, n, a, b, c, seed, actual, fixed, array, oracle);
    exit(2);
}

static void test_vector(uint32_t a, uint32_t b, uint32_t c, uint32_t seed)
{
    const uint32_t words[3] = {a, b, c};
    ++vectors;
    for (unsigned n = 3; n != 0; --n) {
        uint32_t fixed;
        uint64_t actual;
        if (n == 3) {
            fixed = jhash_3words(a, b, c, seed);
            actual = native_linux_jhash_3words(a, b, c, seed);
        } else if (n == 2) {
            fixed = jhash_2words(a, b, seed);
            actual = native_linux_jhash_2words(a, b, seed);
        } else {
            fixed = jhash_1word(a, seed);
            actual = native_linux_jhash_1word(a, seed);
        }
        ++fixed_calls;
        ++hia_returns;
        uint32_t array = jhash2(words, n, seed);
        ++array_calls;
        uint32_t oracle = oracle_hash(n, a, b, c, seed);
        ++oracle_checks;
        if (fixed != array || fixed != oracle || actual != (uint64_t)fixed)
            fail(n, a, b, c, seed, actual, fixed, array, oracle);
        fold(n);
        fold(a);
        fold(n >= 2 ? b : 0);
        fold(n == 3 ? c : 0);
        fold(seed);
        fold(actual);
    }
}

static void negative_controls(void)
{
    const uint32_t a = UINT32_C(0x01234567);
    const uint32_t b = UINT32_C(0x89abcdef);
    const uint32_t c = UINT32_C(0xfedcba98);
    const uint32_t seed = UINT32_C(0x13579bdf);
    const uint32_t initial = oracle_add(oracle_add(UINT32_C(0xdeadbeef), seed), 12);
    const uint32_t good3 = oracle_hash(3, a, b, c, seed);
    const uint32_t good1 = oracle_hash(1, a, b, c, seed);
    const uint64_t wanted[8] = {
        good3, good3, good3, good1, good3, good3, good3, good3
    };
    const uint64_t wrong[8] = {
        oracle_hash(3, a, b, c, oracle_add(seed, 4)),
        oracle_hash(3, a, b, c, 0),
        oracle_hash(3, c, b, a, seed),
        oracle_hash(3, a, 0, 0, seed),
        oracle_add(c, initial),
        (uint64_t)good3 | (UINT64_C(1) << 32),
        oracle_final(oracle_add(a, initial), b, c, 14),
        oracle_final(oracle_add(a, initial), oracle_add(b, initial),
                     oracle_add(c, initial), 13)
    };
    const uint64_t frozen_wrong[8] = {
        UINT64_C(892790810), UINT64_C(875734988), UINT64_C(298467615),
        UINT64_C(2116569952), UINT64_C(4041348466), UINT64_C(4600228896),
        UINT64_C(3413258879), UINT64_C(889384276)
    };
    if (good3 != UINT32_C(305261600) || good1 != UINT32_C(2421638720)) {
        fputs("FAIL frozen negative-control reference\n", stderr);
        exit(3);
    }
    for (unsigned i = 0; i < 8; ++i) {
        if (wrong[i] == wanted[i] || wrong[i] != frozen_wrong[i]) {
            fprintf(stderr, "FAIL negative-control=%u actual=%" PRIu64 "\n", i, wrong[i]);
            exit(3);
        }
    }
}

static uint32_t next_word(void)
{
    rng_state = rng_state * UINT32_C(1664525) + UINT32_C(1013904223);
    return rng_state;
}

int main(void)
{
    static const uint32_t words[] = {
        UINT32_C(0), UINT32_C(1), UINT32_C(2), UINT32_C(3),
        UINT32_C(0x7fffffff), UINT32_C(0x80000000),
        UINT32_C(0xfffffffe), UINT32_C(0xffffffff),
        UINT32_C(0x55555555), UINT32_C(0xaaaaaaaa),
        UINT32_C(0xdeadbeef), UINT32_C(0x21524111)
    };
    static const uint32_t seeds[] = {
        UINT32_C(0), UINT32_C(1), UINT32_C(0xffffffff), UINT32_C(0xdeadbeef),
        UINT32_C(0x21524111), UINT32_C(0x2152410d),
        UINT32_C(0x21524109), UINT32_C(0x21524105)
    };
    _Static_assert(sizeof(words) / sizeof(words[0]) == 12, "boundary word count");
    _Static_assert(sizeof(seeds) / sizeof(seeds[0]) == 8, "seed count");
    negative_controls();
    for (unsigned ai = 0; ai < 12; ++ai)
        for (unsigned bi = 0; bi < 12; ++bi)
            for (unsigned ci = 0; ci < 12; ++ci)
                for (unsigned si = 0; si < 8; ++si)
                    test_vector(words[ai], words[bi], words[ci], seeds[si]);
    if (vectors != UINT64_C(13824) || fingerprint != UINT64_C(0x90773da2400d4a0a)) {
        fputs("FAIL boundary corpus checkpoint\n", stderr);
        return 4;
    }
    for (unsigned bit = 0; bit < 32; ++bit) {
        uint32_t x = UINT32_C(1) << bit;
        for (unsigned si = 0; si < 8; ++si) {
            test_vector(x, 0, 0, seeds[si]);
            test_vector(0, x, 0, seeds[si]);
            test_vector(0, 0, x, seeds[si]);
            test_vector(x, ~x, x ^ UINT32_C(0x55555555), seeds[si]);
        }
    }
    if (vectors != UINT64_C(14848) || fingerprint != UINT64_C(0xea1f46869b207590)) {
        fputs("FAIL bit-lane corpus checkpoint\n", stderr);
        return 4;
    }
    for (unsigned i = 0; i < 4096; ++i) {
        uint32_t a = next_word();
        uint32_t b = next_word();
        uint32_t c = next_word();
        uint32_t seed = next_word();
        test_vector(a, b, c, seed);
    }
    if (vectors != UINT64_C(18944) || hia_returns != UINT64_C(56832) ||
        fixed_calls != hia_returns || array_calls != hia_returns ||
        oracle_checks != hia_returns || rng_state != UINT32_C(3321477621) ||
        fingerprint != UINT64_C(0xde309fa4c364322c)) {
        fputs("FAIL complete corpus or fingerprint\n", stderr);
        return 4;
    }
    printf("{\"schema\":\"heptakernel.linux-jhash-words-native.v1\","
           "\"status\":\"NATIVE_REFERENCE_ORACLE_PASS\","
           "\"vectors\":%" PRIu64 ",\"HIA_returns\":%" PRIu64 ","
           "\"Linux_fixedword_reference_calls\":%" PRIu64 ","
           "\"Linux_array_reference_calls\":%" PRIu64 ","
           "\"bit_oracle_checks\":%" PRIu64 ",\"negative_controls\":8,"
           "\"fingerprint\":\"%016" PRIx64 "\"}\n",
           vectors, hia_returns, fixed_calls, array_calls, oracle_checks, fingerprint);
    return 0;
}
