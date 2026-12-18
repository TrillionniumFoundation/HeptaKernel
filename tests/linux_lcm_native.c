/* SPDX-License-Identifier: GPL-2.0-only */
/* Finite future native fixture. This file is source, not an execution receipt. */
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_lcm_reference.h"

#if !defined(__x86_64__) || !defined(__SIZEOF_INT128__)
#error "x86-64 LP64 with an unsigned 128-bit integer type is required"
#endif
_Static_assert(sizeof(unsigned __int128) == 16, "128-bit arithmetic required");
_Static_assert(sizeof(unsigned long) == sizeof(uint64_t), "64-bit scalar ABI");
extern unsigned long lcm(unsigned long left, unsigned long right);
extern unsigned long lcm_not_zero(unsigned long left, unsigned long right);

static const unsigned long edge_words[] = {
    0x0000000000000000UL, 0x0000000000000001UL, 0x0000000000000002UL, 0x0000000000000003UL,
    0x0000000000000004UL, 0x0000000000000005UL, 0x0000000000000007UL, 0x0000000000000008UL,
    0x0000000000000009UL, 0x000000000000000fUL, 0x0000000000000010UL, 0x0000000000000011UL,
    0x000000000000001fUL, 0x0000000000000020UL, 0x0000000000000021UL, 0x000000000000003fUL,
    0x0000000000000040UL, 0x0000000000000041UL, 0x000000000000007fUL, 0x0000000000000080UL,
    0x0000000000000081UL, 0x00000000000000ffUL, 0x0000000000000100UL, 0x0000000000000101UL,
    0x00000000000001ffUL, 0x0000000000000200UL, 0x0000000000000201UL, 0x00000000000003ffUL,
    0x0000000000000400UL, 0x0000000000000401UL, 0x00000000000007ffUL, 0x0000000000000800UL,
    0x0000000000000801UL, 0x0000000000000fffUL, 0x0000000000001000UL, 0x0000000000001001UL,
    0x0000000000001fffUL, 0x0000000000002000UL, 0x0000000000002001UL, 0x0000000000003fffUL,
    0x0000000000004000UL, 0x0000000000004001UL, 0x0000000000007fffUL, 0x0000000000008000UL,
    0x0000000000008001UL, 0x000000000000ffffUL, 0x0000000000010000UL, 0x0000000000010001UL,
    0x000000000001ffffUL, 0x0000000000020000UL, 0x0000000000020001UL, 0x000000000003ffffUL,
    0x0000000000040000UL, 0x0000000000040001UL, 0x000000000007ffffUL, 0x0000000000080000UL,
    0x0000000000080001UL, 0x00000000000fffffUL, 0x0000000000100000UL, 0x0000000000100001UL,
    0x00000000001fffffUL, 0x0000000000200000UL, 0x0000000000200001UL, 0x00000000003fffffUL,
    0x0000000000400000UL, 0x0000000000400001UL, 0x00000000007fffffUL, 0x0000000000800000UL,
    0x0000000000800001UL, 0x0000000000ffffffUL, 0x0000000001000000UL, 0x0000000001000001UL,
    0x0000000001ffffffUL, 0x0000000002000000UL, 0x0000000002000001UL, 0x0000000003ffffffUL,
    0x0000000004000000UL, 0x0000000004000001UL, 0x0000000007ffffffUL, 0x0000000008000000UL,
    0x0000000008000001UL, 0x000000000fffffffUL, 0x0000000010000000UL, 0x0000000010000001UL,
    0x000000001fffffffUL, 0x0000000020000000UL, 0x0000000020000001UL, 0x000000003fffffffUL,
    0x0000000040000000UL, 0x0000000040000001UL, 0x000000007fffffffUL, 0x0000000080000000UL,
    0x0000000080000001UL, 0x00000000ffffffffUL, 0x0000000100000000UL, 0x0000000100000001UL,
    0x00000001ffffffffUL, 0x0000000200000000UL, 0x0000000200000001UL, 0x00000003ffffffffUL,
    0x0000000400000000UL, 0x0000000400000001UL, 0x00000007ffffffffUL, 0x0000000800000000UL,
    0x0000000800000001UL, 0x0000000fffffffffUL, 0x0000001000000000UL, 0x0000001000000001UL,
    0x0000001fffffffffUL, 0x0000002000000000UL, 0x0000002000000001UL, 0x0000003fffffffffUL,
    0x0000004000000000UL, 0x0000004000000001UL, 0x0000007fffffffffUL, 0x0000008000000000UL,
    0x0000008000000001UL, 0x000000ffffffffffUL, 0x0000010000000000UL, 0x0000010000000001UL,
    0x000001ffffffffffUL, 0x0000020000000000UL, 0x0000020000000001UL, 0x000003ffffffffffUL,
    0x0000040000000000UL, 0x0000040000000001UL, 0x000007ffffffffffUL, 0x0000080000000000UL,
    0x0000080000000001UL, 0x00000fffffffffffUL, 0x0000100000000000UL, 0x0000100000000001UL,
    0x00001fffffffffffUL, 0x0000200000000000UL, 0x0000200000000001UL, 0x00003fffffffffffUL,
    0x0000400000000000UL, 0x0000400000000001UL, 0x00007fffffffffffUL, 0x0000800000000000UL,
    0x0000800000000001UL, 0x0000ffffffffffffUL, 0x0001000000000000UL, 0x0001000000000001UL,
    0x0001ffffffffffffUL, 0x0002000000000000UL, 0x0002000000000001UL, 0x0003ffffffffffffUL,
    0x0004000000000000UL, 0x0004000000000001UL, 0x0007ffffffffffffUL, 0x0008000000000000UL,
    0x0008000000000001UL, 0x000fffffffffffffUL, 0x0010000000000000UL, 0x0010000000000001UL,
    0x001fffffffffffffUL, 0x0020000000000000UL, 0x0020000000000001UL, 0x003fffffffffffffUL,
    0x0040000000000000UL, 0x0040000000000001UL, 0x007fffffffffffffUL, 0x0080000000000000UL,
    0x0080000000000001UL, 0x00ffffffffffffffUL, 0x0100000000000000UL, 0x0100000000000001UL,
    0x01ffffffffffffffUL, 0x0200000000000000UL, 0x0200000000000001UL, 0x03ffffffffffffffUL,
    0x0400000000000000UL, 0x0400000000000001UL, 0x07ffffffffffffffUL, 0x0800000000000000UL,
    0x0800000000000001UL, 0x0fffffffffffffffUL, 0x1000000000000000UL, 0x1000000000000001UL,
    0x1fffffffffffffffUL, 0x2000000000000000UL, 0x2000000000000001UL, 0x3fffffffffffffffUL,
    0x4000000000000000UL, 0x4000000000000001UL, 0x7fffffffffffffffUL, 0x8000000000000000UL,
    0x8000000000000001UL, 0xffffffffffffffffUL
};
struct counts {
    unsigned long pairs, attempts, returns, linux_checks, oracle_checks;
    unsigned long brute_checks, brute_additions, zero_pairs, both_zero_pairs;
    unsigned long overflow_pairs, coprime_pairs, max_euclid_steps;
    unsigned long groups[5];
};
static struct counts count;
static unsigned long fingerprint = 0x6a09e667f3bcc909UL;
static unsigned long random_state = 0x9e3779b97f4a7c15UL;

static void require(bool condition, const char *label)
{
    if (!condition) {
        fprintf(stderr, "fixture invariant: %s\n", label);
        exit(1);
    }
}

static void equal_word(const char *label, unsigned long a, unsigned long b,
                       unsigned long actual, unsigned long expected)
{
    if (actual != expected) {
        fprintf(stderr, "%s left=%016lx right=%016lx got=%016lx expected=%016lx\n",
                label, a, b, actual, expected);
        exit(1);
    }
}

static unsigned long euclidean_gcd(unsigned long a, unsigned long b,
                                   unsigned long *steps)
{
    *steps = 0;
    while (b) {
        unsigned long remainder = a % b;
        a = b;
        b = remainder;
        ++*steps;
        require(*steps <= 128, "Euclidean step bound");
    }
    return a;
}

static unsigned long minimum_multiple_small(unsigned long a, unsigned long b)
{
    require(a < 256 && b < 256, "small oracle input domain");
    if (!a || !b)
        return 0;
    unsigned long low = a < b ? a : b;
    unsigned long high = a > b ? a : b;
    unsigned long value = high;
    while (value % low) {
        value += high;
        ++count.brute_additions;
        require(value <= 65025, "small oracle finite bound");
    }
    return value;
}

static void mix_word(unsigned long word)
{
    fingerprint = (fingerprint ^ word) * 0x100000001b3UL;
}

static void check_case(unsigned long a, unsigned long b, unsigned int group)
{
    require(group < 5, "case group");
    unsigned long steps;
    unsigned long divisor = euclidean_gcd(a, b, &steps);
    if (steps > count.max_euclid_steps)
        count.max_euclid_steps = steps;
    unsigned __int128 full_product = (unsigned __int128)a * (unsigned __int128)b;
    unsigned __int128 exact = 0;
    if (a && b) {
        require(divisor != 0 && a % divisor == 0 && b % divisor == 0,
                "positive exact common divisor");
        /* This oracle multiplies before dividing in 128 bits. */
        exact = full_product / divisor;
        require(exact % a == 0 && exact % b == 0, "exact common multiple");
    } else {
        ++count.zero_pairs;
        if (!a && !b)
            ++count.both_zero_pairs;
    }
    unsigned long expected = (unsigned long)exact;
    /* For nonzero a,b the 2-adic order is max(v2(a),v2(b)) <= 63. */
    if (a && b)
        require(expected != 0, "nonzero inputs cannot wrap LCM to zero");
    unsigned long expected_not_zero = !a ? b : !b ? a : expected;
    if (exact > ULONG_MAX)
        ++count.overflow_pairs;
    if (divisor == 1)
        ++count.coprime_pairs;
    if (group == 0) {
        unsigned long brute = minimum_multiple_small(a, b);
        equal_word("minimum-positive-multiple", a, b, brute, expected);
        ++count.brute_checks;
    }

    unsigned long reference = linux_reference_lcm(a, b);
    ++count.linux_checks;
    equal_word("Linux-reference-lcm-vs-u128", a, b, reference, expected);
    unsigned long reference_not_zero = linux_reference_lcm_not_zero(a, b);
    ++count.linux_checks;
    equal_word("Linux-reference-lcm_not_zero-vs-u128", a, b,
               reference_not_zero, expected_not_zero);

    ++count.attempts;
    unsigned long actual = lcm(a, b);
    ++count.returns;
    equal_word("HIA-lcm-vs-Linux", a, b, actual, reference);
    equal_word("HIA-lcm-vs-u128", a, b, actual, expected);
    ++count.oracle_checks;
    ++count.attempts;
    unsigned long actual_not_zero = lcm_not_zero(a, b);
    ++count.returns;
    equal_word("HIA-lcm_not_zero-vs-Linux", a, b,
               actual_not_zero, reference_not_zero);
    equal_word("HIA-lcm_not_zero-vs-u128", a, b,
               actual_not_zero, expected_not_zero);
    ++count.oracle_checks;
    mix_word(group);
    mix_word(a);
    mix_word(b);
    mix_word(actual);
    mix_word(actual_not_zero);
    ++count.pairs;
    ++count.groups[group];
}

static unsigned long next_word(void)
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 7;
    random_state ^= random_state << 17;
    return random_state;
}

int main(void)
{
    require(sizeof(edge_words) / sizeof(edge_words[0]) == 190, "edge count");
    for (unsigned long a = 0; a < 256; ++a)
        for (unsigned long b = 0; b < 256; ++b)
            check_case(a, b, 0);
    for (unsigned long i = 0; i < 190; ++i)
        for (unsigned long j = 0; j < 190; ++j)
            check_case(edge_words[i], edge_words[j], 1);
    for (unsigned int shift = 0; shift < 64; ++shift) {
        unsigned long bound = ULONG_MAX >> shift;
        for (unsigned long a = 1; a <= 31 && a <= bound; a += 2)
            for (unsigned long b = 1; b <= 31 && b <= bound; b += 2)
                check_case(a << shift, b << shift, 2);
    }
    for (unsigned long delta = 0; delta < 1024; ++delta)
        check_case(ULONG_MAX - delta, ULONG_MAX - delta - 1UL, 3);
    for (unsigned long i = 0; i < 4096; ++i) {
        unsigned long a = next_word();
        unsigned long b = next_word();
        check_case(a, b, 4);
    }
    require(count.groups[0] == 65536 && count.groups[1] == 36100 &&
            count.groups[2] == 15445 && count.groups[3] == 1024 &&
            count.groups[4] == 4096, "group totals");
    require(count.pairs == 122201 && count.attempts == 244402 &&
            count.returns == 244402 && count.linux_checks == 244402 &&
            count.oracle_checks == 244402, "complete return totals");
    require(count.brute_checks == 65536 && count.brute_additions == 3993154,
            "small multiple totals");
    require(count.zero_pairs == 890 && count.both_zero_pairs == 2,
            "zero-input totals");
    require(count.overflow_pairs == 21608 && count.coprime_pairs == 69597 &&
            count.max_euclid_steps == 54, "wide arithmetic totals");
    require(random_state == 0x7218c8081b68e083UL, "random sequence endpoint");
    require(fingerprint == 0x7360f51eadddec1dUL, "ordered actual-result fingerprint");
    printf("{\"status\":\"PASS\",\"pairs\":%lu,\"attempts\":%lu,\"returns\":%lu,"
           "\"linux_checks\":%lu,\"oracle_checks\":%lu,\"small_checks\":%lu,"
           "\"small_additions\":%lu,\"zero_pairs\":%lu,\"both_zero_pairs\":%lu,"
           "\"overflow_pairs\":%lu,\"coprime_pairs\":%lu,\"max_euclid_steps\":%lu,"
           "\"groups\":[%lu,%lu,%lu,%lu,%lu],\"fingerprint\":\"%016lx\"}\n",
           count.pairs, count.attempts, count.returns, count.linux_checks,
           count.oracle_checks, count.brute_checks, count.brute_additions,
           count.zero_pairs, count.both_zero_pairs, count.overflow_pairs,
           count.coprime_pairs, count.max_euclid_steps,
           count.groups[0], count.groups[1], count.groups[2], count.groups[3],
           count.groups[4], fingerprint);
    return 0;
}
