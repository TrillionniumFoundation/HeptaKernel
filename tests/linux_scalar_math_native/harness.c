/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Finite x86-64 LP64 ABI comparison against the original Linux numeric C.
 * Every tested input and result is emitted; no kernel/ILP32 claim is made.
 * MATH_KIND is exactly 1 (sqrt), 2 (gcd), or 3 (pow), fixed by the collector.
 */
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

_Static_assert(CHAR_BIT == 8 && sizeof(unsigned long) == 8, "LP64 only");
_Static_assert(sizeof(unsigned int) == 4 && sizeof(unsigned long long) == 8, "Linux u32/u64");
_Static_assert(sizeof(uint64_t) == 8 && ULONG_MAX == UINT64_MAX, "full unsigned word");
#if !defined(__x86_64__)
#error This ABI campaign is x86-64 only.
#endif
#if MATH_KIND == 1
#define MODULE "sqrt"
#define REFERENCE_COUNT 1
#define REGULAR_CASES 1772
extern unsigned long int_sqrt(unsigned long);
extern unsigned long reference_int_sqrt(unsigned long);
#elif MATH_KIND == 2
#define MODULE "gcd"
#define REFERENCE_COUNT 2
#define REGULAR_CASES 2496
extern unsigned long gcd(unsigned long, unsigned long);
extern unsigned long reference_gcd_fallback(unsigned long, unsigned long);
extern unsigned long reference_gcd_ffs(unsigned long, unsigned long);
#elif MATH_KIND == 3
#define MODULE "pow"
#define REFERENCE_COUNT 1
#define REGULAR_CASES 2528
extern unsigned long long int_pow(unsigned long long, unsigned int);
extern unsigned long long reference_int_pow(unsigned long long, unsigned int);
#else
#error A single exact MATH_KIND is required.
#endif

static uint64_t sequence = UINT64_C(0x58c8180c0ffee123);
static uint64_t next_word(void)
{
    sequence = sequence * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    return sequence;
}
static const uint64_t edges[24] = {
    0,1,2,3,4,5,7,8,9,15,16,17,31,32,33,
    UINT64_C(0xffffffff),UINT64_C(0x100000000),
    UINT64_C(0x7fffffffffffffff),UINT64_C(0x8000000000000000),
    UINT64_C(0x8000000000000001),UINT64_C(0xfffffffffffffffe),
    UINT64_MAX,UINT64_C(0xaaaaaaaaaaaaaaaa),UINT64_C(0x5555555555555555)
};

#if MATH_KIND == 1
/* Independent binary search over candidate roots, with exact 128-bit squares. */
static uint64_t oracle(uint64_t a, uint64_t b)
{
    (void)b;
    uint64_t lo = 0, hi = UINT64_C(1) << 32;
    while (lo + 1 < hi) {
        uint64_t mid = lo + (hi - lo) / 2;
        if ((__uint128_t)mid * mid <= a) lo = mid;
        else hi = mid;
    }
    if (!((__uint128_t)lo * lo <= a &&
          (__uint128_t)(lo + 1) * (lo + 1) > a)) abort();
    return lo;
}
#elif MATH_KIND == 2
/* Independent remainder Euclid, not the original binary subtraction algorithm. */
static uint64_t oracle(uint64_t a, uint64_t b)
{
    while (b) {
        uint64_t remainder = a % b;
        a = b;
        b = remainder;
    }
    return a;
}
#else
/* Independent left-to-right 32-bit exponent scan; each product is exact128. */
static uint64_t oracle(uint64_t a, uint64_t b)
{
    uint64_t r = 1;
    uint32_t exponent = (uint32_t)b;
    for (int bit = 31; bit >= 0; --bit) {
        r = (uint64_t)((__uint128_t)r * r);
        if ((exponent >> bit) & 1U)
            r = (uint64_t)((__uint128_t)r * a);
    }
    return r;
}
#endif

static uint64_t count = 0, negative_count = 0;
static uint64_t checksum = UINT64_C(0xcbf29ce484222325);
static void check(uint64_t a, uint64_t b, const char *fault, uint64_t mutant)
{
    uint64_t wanted = oracle(a, b), actual, first, second = 0;
#if MATH_KIND == 1
    if (b != 0) abort();
    actual = int_sqrt((unsigned long)a);
    first = reference_int_sqrt((unsigned long)a);
#elif MATH_KIND == 2
    actual = gcd((unsigned long)a, (unsigned long)b);
    first = reference_gcd_fallback((unsigned long)a, (unsigned long)b);
    second = reference_gcd_ffs((unsigned long)a, (unsigned long)b);
#else
    if (b > UINT32_MAX) abort();
    actual = int_pow((unsigned long long)a, (unsigned int)b);
    first = reference_int_pow((unsigned long long)a, (unsigned int)b);
#endif
    if (actual != wanted || first != wanted ||
        (REFERENCE_COUNT == 2 && second != wanted) || (fault && actual == mutant)) {
        fprintf(stderr, "native mismatch module=%s index=%" PRIu64
                " a=%016" PRIx64 " b=%016" PRIx64 " HIA=%016" PRIx64
                " oracle=%016" PRIx64 " C1=%016" PRIx64 " C2=%016" PRIx64 "\n",
                MODULE, count + 1, a, b, actual, wanted, first, second);
        exit(70);
    }
    ++count;
    if (fault) ++negative_count;
    checksum = (checksum ^ a) * UINT64_C(1099511628211);
    checksum = (checksum ^ b) * UINT64_C(1099511628211);
    checksum = (checksum ^ actual) * UINT64_C(1099511628211);
    printf("{\"kind\":\"%s\",\"index\":%" PRIu64
           ",\"a\":\"%016" PRIx64 "\",\"b\":\"%016" PRIx64
           "\",\"hia\":\"%016" PRIx64 "\",\"oracle\":\"%016" PRIx64
           "\",\"linux\":[\"%016" PRIx64 "\"", fault ? "negative" : "case",
           count, a, b, actual, wanted, first);
    if (REFERENCE_COUNT == 2) printf(",\"%016" PRIx64 "\"", second);
    if (fault)
        printf("],\"fault\":\"%s\",\"mutant\":\"%016" PRIx64 "\"}\n", fault, mutant);
    else
        printf("],\"fault\":null,\"mutant\":null}\n");
    if (ferror(stdout)) exit(71);
}

int main(void)
{
#if MATH_KIND == 1
    /* The shared edge table is used below, including all-ones and alternating bits. */
    for (uint64_t a = 0; a < 1024; ++a) check(a, 0, NULL, 0);
    for (unsigned bit = 0; bit < 64; ++bit) {
        uint64_t p = UINT64_C(1) << bit;
        check(p - 1, 0, NULL, 0);
        check(p, 0, NULL, 0);
        check(p + 1, 0, NULL, 0);
    }
    const uint64_t roots[12] = {
        0,1,2,3,15,16,17,65535,65536,65537,UINT64_C(2147483648),UINT64_C(4294967295)
    };
    for (unsigned i = 0; i < 12; ++i) {
        uint64_t square = (uint64_t)((__uint128_t)roots[i] * roots[i]);
        check(square ? square - 1 : 0, 0, NULL, 0);
        check(square, 0, NULL, 0);
        check(square + 1, 0, NULL, 0);
    }
    for (unsigned i = 16; i < 24; ++i) check(edges[i], 0, NULL, 0);
    for (unsigned i = 0; i < 512; ++i) check(next_word(), 0, NULL, 0);
    check(4, 0, "identity_instead_of_sqrt", 4);
    check(2, 0, "ceil_instead_of_floor", 2);
    check(UINT64_C(0x100000000), 0, "truncate_input_to_u32", 0);
#elif MATH_KIND == 2
    for (uint64_t a = 0; a < 32; ++a)
        for (uint64_t b = 0; b < 32; ++b) check(a, b, NULL, 0);
    for (unsigned i = 0; i < 24; ++i)
        for (unsigned j = 0; j < 24; ++j) check(edges[i], edges[j], NULL, 0);
    for (unsigned bit = 0; bit < 64; ++bit) {
        uint64_t p = UINT64_C(1) << bit;
        check(0, p, NULL, 0); check(p, 0, NULL, 0); check(p, p, NULL, 0);
        check(p, p - 1, NULL, 0); check(p - 1, p, NULL, 0); check(p, UINT64_MAX, NULL, 0);
    }
    for (unsigned i = 0; i < 512; ++i) {
        uint64_t a = next_word(), b = next_word();
        check(a, b, NULL, 0);
    }
    check(0, 5, "and_instead_of_or_for_zero", 0);
    check(6, 4, "lcm_instead_of_gcd", 12);
    check(UINT64_C(0x100000000), 0, "truncate_to_u32", 0);
#else
    const uint32_t exponents[20] = {
        0,1,2,3,4,5,7,8,15,16,17,31,32,33,63,64,
        UINT32_C(0x7fffffff),UINT32_C(0x80000000),UINT32_C(0xfffffffe),UINT32_MAX
    };
    const uint32_t selected[8] = {0,1,2,3,31,32,UINT32_C(0x80000000),UINT32_MAX};
    for (unsigned i = 0; i < 24; ++i)
        for (unsigned j = 0; j < 20; ++j) check(edges[i], exponents[j], NULL, 0);
    for (unsigned bit = 0; bit < 64; ++bit) {
        uint64_t p = UINT64_C(1) << bit;
        for (unsigned j = 0; j < 8; ++j) {
            check(p - 1, selected[j], NULL, 0);
            check(p, selected[j], NULL, 0);
            check(p + 1, selected[j], NULL, 0);
        }
    }
    for (unsigned i = 0; i < 512; ++i) {
        uint64_t a = next_word();
        uint32_t exponent = (uint32_t)next_word();
        check(a, exponent, NULL, 0);
    }
    check(0, 0, "zero_instead_of_empty_product", 0);
    check(UINT64_C(0x100000000), 1, "truncate_base_to_u32", 0);
    check(3, 2, "double_instead_of_square", 6);
#endif
    if (count != REGULAR_CASES + 3 || negative_count != 3) return 72;
    printf("{\"schema\":\"heptakernel.linux-scalar-math-native-abi.v1\","
           "\"status\":\"NATIVE_ABI_PASS\",\"module\":\"%s\",\"data_model\":\"LP64\","
           "\"regular_cases\":%u,\"negative_controls_detected\":3,\"hia_calls\":%" PRIu64
           ",\"reference_calls\":%" PRIu64 ",\"checksum_hex\":\"%016" PRIx64
           "\",\"ILP32_native_ABI_qualified\":false,\"kernel_runtime_qualified\":false}\n",
           MODULE, (unsigned)REGULAR_CASES, count, count * REFERENCE_COUNT, checksum);
    return fflush(stdout) == 0 && !ferror(stdout) ? 0 : 73;
}
