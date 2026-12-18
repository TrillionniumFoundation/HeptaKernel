/* SPDX-License-Identifier: GPL-2.0-only */
/* Finite fixture source. Predicted counters are not execution results. */
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_gcd_reference.h"

#if !defined(__x86_64__)
#error "x86-64 LP64 scalar ABI is required"
#endif
_Static_assert(sizeof(unsigned long) == 8 && ULONG_MAX == UINT64_MAX,
               "64-bit unsigned-long ABI");
extern unsigned long gcd(unsigned long left, unsigned long right);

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
    unsigned long small_checks, small_candidates, zero_pairs, both_zero_pairs;
    unsigned long coprime_pairs, max_euclid_steps, groups[6];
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

static void mix_word(unsigned long word)
{
    fingerprint = (fingerprint ^ word) * 0x100000001b3UL;
}

static unsigned long greatest_divisor_small(unsigned long a, unsigned long b)
{
    require(a < 256 && b < 256, "small divisor oracle domain");
    unsigned long bound = a > b ? a : b;
    unsigned long result = 0;
    for (unsigned long divisor = 1; divisor <= bound; ++divisor) {
        ++count.small_candidates;
        if (a % divisor == 0 && b % divisor == 0)
            result = divisor;
    }
    return result;
}

static void check_case(unsigned long a, unsigned long b, unsigned int group)
{
    require(group < 6, "case group");
    unsigned long steps;
    unsigned long expected = euclidean_gcd(a, b, &steps);
    if (steps > count.max_euclid_steps)
        count.max_euclid_steps = steps;
    if (expected)
        require(a % expected == 0 && b % expected == 0, "positive common divisor");
    else
        require(a == 0 && b == 0, "only double zero has zero gcd");
    if (!a || !b) {
        ++count.zero_pairs;
        if (!a && !b)
            ++count.both_zero_pairs;
    }
    if (expected == 1)
        ++count.coprime_pairs;
    if (group == 0) {
        equal_word("complete-small-divisor-enumeration", a, b,
                   greatest_divisor_small(a, b), expected);
        ++count.small_checks;
    }
    unsigned long reference = linux_reference_gcd(a, b);
    ++count.linux_checks;
    equal_word("Linux-reference-vs-Euclidean", a, b, reference, expected);
    unsigned long reverse_reference = linux_reference_gcd(b, a);
    ++count.linux_checks;
    equal_word("Linux-reverse-reference-vs-Euclidean", b, a, reverse_reference, expected);
    ++count.attempts;
    unsigned long actual = gcd(a, b);
    ++count.returns;
    equal_word("HIA-vs-Linux", a, b, actual, reference);
    equal_word("HIA-vs-Euclidean", a, b, actual, expected);
    ++count.oracle_checks;
    ++count.attempts;
    unsigned long reverse = gcd(b, a);
    ++count.returns;
    equal_word("HIA-reverse-vs-Linux", b, a, reverse, reverse_reference);
    equal_word("HIA-symmetry-vs-Euclidean", b, a, reverse, expected);
    ++count.oracle_checks;
    mix_word(group);
    mix_word(a);
    mix_word(b);
    mix_word(actual);
    mix_word(reverse);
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
    unsigned long fib_a = 0, fib_b = 1;
    for (;;) {
        check_case(fib_a, fib_b, 5);
        if (fib_a > ULONG_MAX - fib_b)
            break;
        unsigned long sum = fib_a + fib_b;
        fib_a = fib_b;
        fib_b = sum;
    }
    require(count.groups[0] == 65536 && count.groups[1] == 36100 &&
            count.groups[2] == 15445 && count.groups[3] == 1024 &&
            count.groups[4] == 4096 && count.groups[5] == 93, "group totals");
    require(count.pairs == 122294 && count.attempts == 244588 &&
            count.returns == 244588 && count.linux_checks == 244588 &&
            count.oracle_checks == 244588, "complete return totals");
    require(count.small_checks == 65536 && count.small_candidates == 11152000,
            "complete small divisor totals");
    require(count.zero_pairs == 891 && count.both_zero_pairs == 2 &&
            count.coprime_pairs == 69690 && count.max_euclid_steps == 92,
            "wide arithmetic totals");
    require(random_state == 0x7218c8081b68e083UL, "random sequence endpoint");
    require(fib_a == 7540113804746346429UL && fib_b == 12200160415121876738UL,
            "largest representable Fibonacci pair");
    require(fingerprint == 0xfb3719dfd470d474UL, "ordered actual-result fingerprint");
    printf("{\"status\":\"PASS\",\"pairs\":%lu,\"attempts\":%lu,\"returns\":%lu,"
           "\"linux_checks\":%lu,\"oracle_checks\":%lu,\"small_checks\":%lu,"
           "\"small_candidates\":%lu,\"zero_pairs\":%lu,\"both_zero_pairs\":%lu,"
           "\"coprime_pairs\":%lu,\"max_euclid_steps\":%lu,"
           "\"groups\":[%lu,%lu,%lu,%lu,%lu,%lu],\"fingerprint\":\"%016lx\"}\n",
           count.pairs, count.attempts, count.returns, count.linux_checks,
           count.oracle_checks, count.small_checks, count.small_candidates,
           count.zero_pairs, count.both_zero_pairs, count.coprime_pairs,
           count.max_euclid_steps, count.groups[0], count.groups[1], count.groups[2],
           count.groups[3], count.groups[4], count.groups[5], fingerprint);
    return 0;
}
