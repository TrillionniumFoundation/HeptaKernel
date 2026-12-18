/* SPDX-License-Identifier: GPL-2.0 */
#define _GNU_SOURCE
#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "linux_rational_reference.h"

_Static_assert(CHAR_BIT == 8 && sizeof(size_t) == 8, "LP64 eight-bit-byte fixture");
extern uint64_t native_linux_rational_best_approximation(void *, size_t,
    uint64_t, uint64_t, uint64_t, uint64_t);

struct input { uint64_t n, d, maxn, maxd; };
struct pair { uint64_t n, d; };
static unsigned char *mapping, *backing, *expected;
static size_t page_size;
static uint64_t attempts, successes, short_views, ordinary_cases;
static uint64_t reference_calls, mathematical_cases, mathematical_candidates;
static uint64_t whole_buffer_bytes_compared, ffi_short_controls;
static uint64_t zero_numerator_bound_cases, zero_denominator_bound_cases, both_zero_bound_cases;
static uint64_t zero_bound_oracle_cases, zero_bound_math_reclassified_cases;
static uint64_t zero_bound_math_nonzero_results;

static void fail(const char *what)
{
    fprintf(stderr, "rational fixture: %s\n", what);
    exit(1);
}

static void fail_case(const char *what, struct input x, struct pair answer)
{
    fprintf(stderr,
        "rational tuple: n=%" PRIu64 " d=%" PRIu64
        " maxn=%" PRIu64 " maxd=%" PRIu64
        " answer_n=%" PRIu64 " answer_d=%" PRIu64 "\n",
        x.n, x.d, x.maxn, x.maxd, answer.n, answer.d);
    fail(what);
}

static uint64_t load64(const unsigned char *p)
{
    uint64_t result = 0;
    for (unsigned i = 0; i < 8; ++i)
        result += (uint64_t)p[i] << (8u * i);
    return result;
}

static void store64(unsigned char *p, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        p[i] = (unsigned char)value;
        value >>= 8;
    }
}

static void fill_backing(uint64_t salt)
{
    for (size_t i = 0; i < page_size; ++i)
        backing[i] = (unsigned char)(0xa5u ^ i ^ salt);
    memcpy(expected, backing, page_size);
}

static size_t placement(unsigned which)
{
    if (which == 0) return 0;
    if (which == 1) return page_size - 16;
    return 1;
}

static __uint128_t absolute_error_numerator(struct input x, uint64_t n, uint64_t d)
{
    __uint128_t a = (__uint128_t)x.n * d;
    __uint128_t b = (__uint128_t)n * x.d;
    return a >= b ? a - b : b - a;
}

/* Full fraction enumeration, independent of continued fractions. This is called
 * only with n <= 65535, 1 <= d <= 65535, 1 <= maxn <= 31 and 1 <= maxd <= 32.
 * The exact cross-products fit comfortably in unsigned 128 bits.
 * Every tie is accepted here; the original Linux body separately fixes ties. */
static void check_mathematical_optimum(struct input x, struct pair answer)
{
    if (x.n > 65535 || !x.d || x.d > 65535 || !x.maxn || x.maxn > 31 ||
        !x.maxd || x.maxd > 32) fail_case("independent oracle domain", x, answer);
    if (!answer.d || answer.n > x.maxn || answer.d > x.maxd)
        fail_case("bounded mathematical answer", x, answer);
    __uint128_t answer_error = absolute_error_numerator(x, answer.n, answer.d);
    for (uint64_t den = 1; den <= x.maxd; ++den) {
        for (uint64_t num = 0; num <= x.maxn; ++num) {
            __uint128_t error = absolute_error_numerator(x, num, den);
            if (error * answer.d < answer_error * den)
                fail_case("a closer enumerated fraction exists", x, answer);
            ++mathematical_candidates;
        }
    }
    ++mathematical_cases;
}

/* Independent closed form for every zero-upper-bound input in this fixture.
 * With d == 0 the fixed Linux body returns its initial 1/0. With maxd == 0
 * and positive d, the first semiconvergent is maxn/1. Otherwise maxn == 0:
 * n == 0 or n >= d gives 0/1; for 0 < n < d, the second convergent exceeds
 * maxn and chooses 1/maxd exactly when twice maxd exceeds floor(d/n).
 * The tie term is zero. Twice maxd deliberately wraps in unsigned 64 bits.
 * These are compatibility results, including outputs outside zero bounds. */
static void check_zero_bound_compatibility(struct input x, struct pair answer)
{
    if (x.maxn && x.maxd) fail_case("zero-bound oracle domain", x, answer);
    struct pair want = {0, 1};
    if (!x.d) {
        want.n = 1;
        want.d = 0;
    } else if (!x.maxd) {
        want.n = x.maxn;
    } else if (x.n && x.n < x.d) {
        uint64_t twice = UINT64_C(2) * x.maxd;
        if (twice > x.d / x.n) {
            want.n = 1;
            want.d = x.maxd;
        }
    }
    if (answer.n != want.n || answer.d != want.d)
        fail_case("zero-bound Linux compatibility", x, answer);
    ++zero_bound_oracle_cases;
}

static struct pair check_case(struct input x, int mathematical)
{
    unsigned long reference_n = 0, reference_d = 0;
    reference_rational_best_approximation((unsigned long)x.n, (unsigned long)x.d,
        (unsigned long)x.maxn, (unsigned long)x.maxd, &reference_n, &reference_d);
    ++reference_calls;
    struct pair answer = { (uint64_t)reference_n, (uint64_t)reference_d };
    for (unsigned pos = 0; pos < 3; ++pos) {
        size_t at = placement(pos);
        fill_backing(x.n ^ x.d ^ x.maxn ^ x.maxd ^ pos);
        store64(expected + at, answer.n);
        store64(expected + at + 8, answer.d);
        uint64_t status = native_linux_rational_best_approximation(
            backing + at, 16, x.n, x.d, x.maxn, x.maxd);
        ++attempts;
        if (status != 0) fail("successful status word");
        if (load64(backing + at) != answer.n || load64(backing + at + 8) != answer.d)
            fail("exact Linux numerator/denominator");
        if (memcmp(backing, expected, page_size)) fail("output extent or backing changed");
        whole_buffer_bytes_compared += page_size;
        ++successes;
    }
    if (!x.maxn) ++zero_numerator_bound_cases;
    if (!x.maxd) ++zero_denominator_bound_cases;
    if (!x.maxn && !x.maxd) ++both_zero_bound_cases;
    if (!x.maxn || !x.maxd) check_zero_bound_compatibility(x, answer);
    if (mathematical) {
        if (x.maxn && x.maxd) {
            check_mathematical_optimum(x, answer);
        } else {
            ++zero_bound_math_reclassified_cases;
            if (answer.n) ++zero_bound_math_nonzero_results;
        }
    }
    ++ordinary_cases;
    return answer;
}

static void check_short(struct input x, size_t length, unsigned pos)
{
    size_t at = placement(pos);
    fill_backing(x.n ^ x.d ^ length ^ pos);
    uint64_t status = native_linux_rational_best_approximation(
        backing + at, length, x.n, x.d, x.maxn, x.maxd);
    ++attempts;
    if (status != 2) fail("short-view status");
    if (memcmp(backing, expected, page_size)) fail("short-view wrote backing");
    whole_buffer_bytes_compared += page_size;
    ++short_views;
}

static uint64_t next_random(uint64_t *state)
{
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

int main(void)
{
    long observed_page = sysconf(_SC_PAGESIZE);
    if (observed_page < 64 || observed_page > 1048576) fail("page size");
    page_size = (size_t)observed_page;
    mapping = mmap(NULL, 3 * page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) fail("mmap");
    backing = mapping + page_size;
    if (mprotect(backing, page_size, PROT_READ | PROT_WRITE)) fail("mprotect");
    expected = malloc(page_size);
    if (!expected) fail("allocation");

    for (size_t i = 0; i < sizeof(test_parameters) / sizeof(test_parameters[0]); ++i) {
        const struct rational_test_param *p = &test_parameters[i];
        struct input x = { p->num, p->den, p->max_num, p->max_den };
        struct pair answer = check_case(x, 0);
        if (answer.n != p->exp_num || answer.d != p->exp_den)
            fail("pinned KUnit vector");
    }

    for (uint64_t n = 0; n < 16; ++n)
        for (uint64_t d = 1; d < 16; ++d)
            for (uint64_t maxn = 1; maxn <= 7; ++maxn)
                for (uint64_t maxd = 1; maxd <= 7; ++maxd)
                    check_case((struct input){n, d, maxn, maxd}, 1);

    const uint64_t edges[] = {
        0, 1, 2, 3, UINT32_MAX, UINT64_C(4294967296),
        UINT64_C(9223372036854775807), UINT64_C(9223372036854775808),
        UINT64_MAX - 1, UINT64_MAX
    };
    for (size_t a = 0; a < 10; ++a)
        for (size_t b = 0; b < 10; ++b)
            for (size_t c = 0; c < 10; ++c)
                for (size_t d = 0; d < 10; ++d)
                    check_case((struct input){edges[a], edges[b], edges[c], edges[d]}, 0);

    uint64_t random_state = UINT64_C(0x726174696f6e616c);
    for (unsigned i = 0; i < 4096; ++i) {
        struct input x;
        x.n = next_random(&random_state);
        x.d = next_random(&random_state);
        x.maxn = next_random(&random_state);
        x.maxd = next_random(&random_state);
        int mathematical = (i & 3u) == 0;
        if (mathematical) {
            x.n &= UINT64_C(65535);
            x.d = (x.d & UINT64_C(65535)) | UINT64_C(1);
            x.maxn &= UINT64_C(31);
            x.maxd = (x.maxd & UINT64_C(31)) + UINT64_C(1);
        }
        check_case(x, mathematical);
    }

    const struct input directed[] = {
        {UINT64_C(12200160415121876738), UINT64_C(7540113804746346429), UINT64_MAX, UINT64_MAX},
        {UINT64_C(7540113804746346429), UINT64_C(12200160415121876738), UINT64_MAX, UINT64_MAX},
        {UINT64_C(12200160415121876738), UINT64_C(7540113804746346429), 32767, 65535},
        {UINT64_C(7540113804746346429), UINT64_C(12200160415121876738), 65535, 32767},
        {UINT64_MAX, 1, UINT64_MAX - 1, 1},
        {1, UINT64_MAX, 1, UINT64_MAX - 1},
        {0, 5, UINT64_MAX, 0},
        {0, 0, 0, 0}
    };
    for (size_t i = 0; i < 8; ++i) {
        struct pair answer = check_case(directed[i], 0);
        if (i == 5 && (answer.n != 0 || answer.d != 1))
            fail("fixed Linux twice-term wrap compatibility");
        if (i == 6 && (answer.n != UINT64_MAX || answer.d != 1))
            fail("fixed Linux zero-denominator-bound compatibility");
        if (i == 7 && (answer.n != 1 || answer.d != 0))
            fail("fixed Linux zero-input-denominator compatibility");
    }

    for (size_t i = 0; i < 8; ++i)
        for (size_t length = 0; length < 16; ++length)
            for (unsigned pos = 0; pos < 3; ++pos)
                check_short(directed[i], length, pos);

    /* Explicit invalid-backing FFI refusal probes. These do not claim legal
     * positive borrowed views or successful NULL/PROT_NONE output access. */
    for (size_t i = 0; i < 4; ++i) {
        for (size_t length = 0; length < 16; ++length) {
            void *pointers[] = { NULL, mapping };
            for (size_t p = 0; p < 2; ++p) {
                struct input x = directed[i + 4];
                uint64_t status = native_linux_rational_best_approximation(
                    pointers[p], length, x.n, x.d, x.maxn, x.maxd);
                ++attempts;
                if (status != 2) fail("invalid-backing short-view refusal");
                ++short_views;
                ++ffi_short_controls;
            }
        }
    }

    if (ordinary_cases != 25872 || attempts != 78128 || successes != 77616 ||
        short_views != 512 || reference_calls != 25872 || mathematical_cases != 12754 ||
        ffi_short_controls != 128 || mathematical_candidates != 517173 ||
        zero_numerator_bound_cases != 1031 || zero_denominator_bound_cases != 1002 ||
        both_zero_bound_cases != 101 || zero_bound_oracle_cases != 1932 ||
        zero_bound_math_reclassified_cases != 30 || zero_bound_math_nonzero_results != 9 ||
        whole_buffer_bytes_compared != UINT64_C(78000) * page_size)
        fail("fixture accounting");

    printf("{\"status\":\"PASS\",\"ordinary_cases\":%" PRIu64
           ",\"attempts\":%" PRIu64 ",\"successes\":%" PRIu64
           ",\"short_view_no_write\":%" PRIu64 ",\"linux_reference_calls\":%" PRIu64
           ",\"mathematical_cases\":%" PRIu64 ",\"mathematical_candidates\":%" PRIu64
           ",\"whole_buffer_bytes_compared\":%" PRIu64 ",\"page_size\":%zu"
           ",\"kunit_vectors\":8,\"placements\":3,\"ffi_short_controls\":%" PRIu64
           ",\"directed_compatibility_controls\":3"
           ",\"zero_numerator_bound_cases\":%" PRIu64
           ",\"zero_denominator_bound_cases\":%" PRIu64
           ",\"both_zero_bound_cases\":%" PRIu64
           ",\"zero_bound_oracle_cases\":%" PRIu64
           ",\"zero_bound_math_reclassified_cases\":%" PRIu64
           ",\"zero_bound_math_nonzero_results\":%" PRIu64 ",\"guest_entries\":0}\n",
           ordinary_cases, attempts, successes, short_views, reference_calls,
           mathematical_cases, mathematical_candidates, whole_buffer_bytes_compared,
           page_size, ffi_short_controls, zero_numerator_bound_cases,
           zero_denominator_bound_cases, both_zero_bound_cases, zero_bound_oracle_cases,
           zero_bound_math_reclassified_cases, zero_bound_math_nonzero_results);
    free(expected);
    if (munmap(mapping, 3 * page_size)) fail("munmap");
    return 0;
}
