/* SPDX-License-Identifier: GPL-2.0-only */
/* Finite fixture source; frozen counters do not assert execution. */
#include <stdbool.h>
#include <stdint.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_int_sqrt_reference.h"

#if !defined(__x86_64__)
#error "x86-64 LP64 scalar ABI is required"
#endif
_Static_assert(sizeof(unsigned long) == 8 && ULONG_MAX == UINT64_MAX && CHAR_BIT == 8,
               "Complete unsigned64 LP64 ABI");
extern unsigned long int_sqrt(unsigned long input);
#define ROOT_MAX 0xffffffffUL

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

static struct {
    unsigned long cases, attempts, returns, linux_checks, oracle_checks;
    unsigned long interval_checks, small_checks, small_candidates, square_checks;
    unsigned long max_binary_steps, groups[5];
} count;
static unsigned long fingerprint = 0xcbf29ce484222325UL;
static unsigned long random_state = 0x9e3779b97f4a7c15UL;

static void require(bool condition, const char *label)
{
    if (!condition) {
        fprintf(stderr, "fixture invariant: %s\n", label);
        exit(1);
    }
}

static void equal_word(const char *label, unsigned long input,
                       unsigned long actual, unsigned long expected)
{
    if (actual != expected) {
        fprintf(stderr, "%s input=%016lx got=%016lx expected=%016lx\n",
                label, input, actual, expected);
        exit(1);
    }
}

static unsigned long division_root(unsigned long input, unsigned long *steps)
{
    unsigned long low = 0, high = ROOT_MAX;
    *steps = 0;
    while (low < high) {
        unsigned long middle = low + (high - low + 1UL) / 2UL;
        require(middle > 0, "nonzero binary-search divisor");
        if (middle <= input / middle)
            low = middle;
        else
            high = middle - 1UL;
        ++*steps;
        require(*steps <= 32, "bounded binary search");
    }
    require(*steps == 32, "complete fixed-domain binary search");
    return low;
}

static void mix_word(unsigned long word)
{
    fingerprint = (fingerprint ^ word) * 0x100000001b3UL;
}

static void check_case(unsigned long input, unsigned int group,
                       bool square_case, unsigned long square_answer)
{
    require(group < 5, "group index");
    unsigned long steps;
    unsigned long expected = division_root(input, &steps);
    unsigned long reference = linux_reference_int_sqrt(input);
    equal_word("original Linux reference", input, reference, expected);
    if (steps > count.max_binary_steps)
        count.max_binary_steps = steps;
    if (group == 0) {
        require(input < 65536UL, "small enumeration input");
        unsigned long brute = 0;
        for (unsigned long candidate = 1;; ++candidate) {
            ++count.small_candidates;
            if (candidate * candidate > input)
                break;
            brute = candidate;
        }
        equal_word("small square enumeration", input, brute, expected);
        ++count.small_checks;
    }
    if (square_case) {
        equal_word("constructed square boundary", input, expected, square_answer);
        ++count.square_checks;
    }
    ++count.attempts;
    unsigned long actual = int_sqrt(input);
    ++count.returns;
    equal_word("HIA versus Linux", input, actual, reference);
    ++count.linux_checks;
    equal_word("HIA versus division oracle", input, actual, expected);
    ++count.oracle_checks;
    require(actual <= ROOT_MAX, "full return carrier range");
    require(actual == 0 || actual <= input / actual, "lower square interval");
    ++count.interval_checks;
    if (actual < ROOT_MAX) {
        unsigned long successor = actual + 1UL;
        require(successor > input / successor, "upper square interval");
    } else {
        /* The next mathematical square is 2^64, above every input word. */
        require(input >= ROOT_MAX * ROOT_MAX, "largest root lower boundary");
    }
    ++count.interval_checks;
    ++count.cases;
    ++count.groups[group];
    mix_word(input);
    mix_word(actual);
    mix_word((unsigned long)group);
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
    for (unsigned long input = 0; input < 65536UL; ++input)
        check_case(input, 0, false, 0);
    for (unsigned long root = 0; root < 65536UL; ++root) {
        unsigned long square = root * root;
        check_case(square, 1, true, root);
        if (root > 0)
            check_case(square - 1UL, 1, true, root - 1UL);
        check_case(square + 1UL, 1, true, root == 0 ? 1UL : root);
    }
    for (unsigned long root = 0xffff0000UL; root <= ROOT_MAX; ++root) {
        unsigned long square = root * root;
        check_case(square, 2, true, root);
        check_case(square - 1UL, 2, true, root - 1UL);
        check_case(square + 1UL, 2, true, root);
    }
    for (unsigned long i = 0; i < 190UL; ++i)
        check_case(edge_words[i], 3, false, 0);
    for (unsigned long i = 0; i < 65536UL; ++i)
        check_case(next_word(), 4, false, 0);
    require(count.groups[0] == 65536UL && count.groups[1] == 196607UL &&
            count.groups[2] == 196608UL && count.groups[3] == 190UL &&
            count.groups[4] == 65536UL, "complete groups");
    require(count.cases == 524477UL && count.attempts == 524477UL &&
            count.returns == 524477UL && count.linux_checks == 524477UL &&
            count.oracle_checks == 524477UL, "complete calls and comparisons");
    require(count.interval_checks == 1048954UL && count.small_checks == 65536UL &&
            count.small_candidates == 11217536UL && count.square_checks == 393215UL &&
            count.max_binary_steps == 32UL, "complete independent checks");
    require(random_state == 0xd63028b03dfd593cUL, "fixed random endpoint");
    require(fingerprint == 0xea821ca3ec7a3ef8UL, "ordered actual-result fingerprint");
    printf("{\"status\":\"PASS\",\"cases\":%lu,\"attempts\":%lu,\"returns\":%lu,"
           "\"linux_checks\":%lu,\"oracle_checks\":%lu,\"interval_checks\":%lu,"
           "\"small_checks\":%lu,\"small_candidates\":%lu,\"square_checks\":%lu,"
           "\"max_binary_steps\":%lu,\"groups\":[%lu,%lu,%lu,%lu,%lu],"
           "\"fingerprint\":\"%016lx\"}\n",
           count.cases, count.attempts, count.returns, count.linux_checks,
           count.oracle_checks, count.interval_checks, count.small_checks,
           count.small_candidates, count.square_checks, count.max_binary_steps,
           count.groups[0], count.groups[1], count.groups[2], count.groups[3],
           count.groups[4], fingerprint);
    return 0;
}
