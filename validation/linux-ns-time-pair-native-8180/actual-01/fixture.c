// SPDX-License-Identifier: GPL-2.0-only
/*
 * Finite ordinary C unit-test fixture for linux_ns_time_pair.hepta.in.
 *
 * Source-only when first published: neither this file nor the linked HIA
 * object has been run by the fixture author.  The expected-recipe.json beside
 * the review packet describes a possible later invocation, not a result.
 *
 * Required ABI: Linux x86-64 SysV, LP64, little-endian, uint32_t result.
 * mutbuf is passed as a real byte-array address followed by its size_t length.
 *
 * The oracle uses signed __int128 quotient/remainder and an explicit floor
 * adjustment.  It does not reproduce the HIA complement-based negative path.
 * __int128 is a documented GCC-compatible extension to the C11 language mode.
 */
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L
#error "This fixture requires the C11 language mode."
#endif
#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__)
#error "This fixture is specified only for Linux x86-64 LP64."
#endif
#if !defined(__SIZEOF_INT128__) || __SIZEOF_INT128__ != 16
#error "This fixture requires a signed 128-bit integer extension."
#endif
#if !defined(__BYTE_ORDER__) || !defined(__ORDER_LITTLE_ENDIAN__)
#error "The compiler must expose its target byte order."
#elif __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "This fixture requires a little-endian target."
#endif

_Static_assert(CHAR_BIT == 8, "Byte width must be eight bits.");
_Static_assert(sizeof(void *) == 8, "Pointer width must be 64 bits.");
_Static_assert(sizeof(size_t) == 8, "size_t must be 64 bits.");
_Static_assert(sizeof(long) == 8, "long must be 64 bits.");
_Static_assert(sizeof(int) == 4, "int must be 32 bits.");
_Static_assert(sizeof(uint64_t) == 8, "uint64_t must be 64 bits.");
_Static_assert(sizeof(uint32_t) == 4, "uint32_t must be 32 bits.");

__extension__ typedef __int128 oracle_int;

extern uint32_t native_linux_ns_to_timespec64(
    uint8_t *output, size_t output_len, uint64_t nanoseconds_bits);
extern uint32_t native_linux_ns_to_kernel_old_timeval64(
    uint8_t *output, size_t output_len, uint64_t nanoseconds_bits);

typedef uint32_t (*conversion_fn)(uint8_t *, size_t, uint64_t);

struct conversion {
    const char *name;
    conversion_fn function;
    uint64_t subsecond_scale;
};

static const struct conversion conversions[] = {
    {"native_linux_ns_to_timespec64",
     native_linux_ns_to_timespec64, UINT64_C(1)},
    {"native_linux_ns_to_kernel_old_timeval64",
     native_linux_ns_to_kernel_old_timeval64, UINT64_C(1000)}
};

static const size_t lengths[] = {
    0, 1, 2, 3, 4, 5, 6, 7,
    8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 31, 64
};
static const size_t skews[] = {0, 1, 7};

#define ARRAY_COUNT(a) (sizeof(a) / sizeof((a)[0]))

enum {
    PREFIX_BYTES = 32,
    MAX_SKEW = 7,
    CAPACITY_BYTES = 64,
    SUFFIX_BYTES = 32,
    STORAGE_BYTES = PREFIX_BYTES + MAX_SKEW + CAPACITY_BYTES + SUFFIX_BYTES,
    FIXED_VECTORS = 32,
    SECOND_CENTERS = 13,
    SECOND_OFFSETS = 11,
    ENDPOINT_STEPS = 64,
    PATTERN_BITS = 64,
    RANDOM_VECTORS = 2048,
    ORACLE_SANITY_CASES = 12,
    EXPECTED_VECTORS = 2607,
    EXPECTED_CALLS = 312840,
    EXPECTED_SHORT_CALLS = 250272,
    EXPECTED_SUCCESS_CALLS = 62568
};

_Static_assert(ARRAY_COUNT(conversions) == 2, "Exactly two typed exports.");
_Static_assert(ARRAY_COUNT(lengths) == 20, "Exactly twenty buffer lengths.");
_Static_assert(ARRAY_COUNT(skews) == 3, "Exactly three byte alignments.");
_Static_assert(
    FIXED_VECTORS + SECOND_CENTERS * SECOND_OFFSETS +
    2 * ENDPOINT_STEPS + 4 * PATTERN_BITS + RANDOM_VECTORS == EXPECTED_VECTORS,
    "Vector inventory must match the expected finite count.");
_Static_assert(
    EXPECTED_VECTORS * 2 * 20 * 3 == EXPECTED_CALLS,
    "Call inventory must match all exports, lengths and alignments.");
_Static_assert(
    EXPECTED_VECTORS * 2 * 16 * 3 == EXPECTED_SHORT_CALLS,
    "Every short length is tested for both exports and all alignments.");
_Static_assert(
    EXPECTED_VECTORS * 2 * 4 * 3 == EXPECTED_SUCCESS_CALLS,
    "Every sufficient length is tested for both exports and all alignments.");

struct oracle_pair {
    uint64_t seconds_bits;
    uint64_t normalized_nanoseconds;
};

struct counters {
    uint64_t vectors;
    uint64_t calls;
    uint64_t short_calls;
    uint64_t success_calls;
    uint64_t calls_per_export[2];
};

/*
 * Interpret all 64 input bits as signed64 without a uint64_t-to-int64_t cast.
 * Every intermediate is representable in signed128.  Negative-to-unsigned
 * conversion of the resulting seconds has the C-defined modulo semantics.
 */
static int oracle_pair_for_bits(uint64_t bits, struct oracle_pair *out)
{
    const oracle_int two_to_64 = ((oracle_int)1) << 64;
    const oracle_int billion = (oracle_int)1000000000;
    oracle_int value = (oracle_int)bits;
    oracle_int seconds;
    oracle_int remainder;

    if ((bits >> 63) != 0)
        value -= two_to_64;
    seconds = value / billion;
    remainder = value % billion;
    if (remainder < 0) {
        --seconds;
        remainder += billion;
    }

    if (remainder < 0 || remainder >= billion ||
        seconds * billion + remainder != value ||
        seconds < (oracle_int)INT64_MIN ||
        seconds > (oracle_int)INT64_MAX)
        return 0;

    out->seconds_bits = (uint64_t)seconds;
    out->normalized_nanoseconds = (uint64_t)remainder;
    return 1;
}

/* Hand-specified checks test the oracle before the first target invocation. */
static int check_oracle_sanity(void)
{
    static const struct {
        uint64_t input_bits;
        uint64_t seconds_bits;
        uint64_t nanoseconds;
        uint64_t microseconds;
    } cases[] = {
        {UINT64_C(0), UINT64_C(0), UINT64_C(0), UINT64_C(0)},
        {UINT64_C(1), UINT64_C(0), UINT64_C(1), UINT64_C(0)},
        {UINT64_C(999999999), UINT64_C(0),
         UINT64_C(999999999), UINT64_C(999999)},
        {UINT64_C(1000000000), UINT64_C(1), UINT64_C(0), UINT64_C(0)},
        {UINT64_C(1000000001), UINT64_C(1), UINT64_C(1), UINT64_C(0)},
        {(uint64_t)(-INT64_C(1)), (uint64_t)(-INT64_C(1)),
         UINT64_C(999999999), UINT64_C(999999)},
        {(uint64_t)(-INT64_C(1001)), (uint64_t)(-INT64_C(1)),
         UINT64_C(999998999), UINT64_C(999998)},
        {(uint64_t)(-INT64_C(1000000000)), (uint64_t)(-INT64_C(1)),
         UINT64_C(0), UINT64_C(0)},
        {(uint64_t)(-INT64_C(1000000001)), (uint64_t)(-INT64_C(2)),
         UINT64_C(999999999), UINT64_C(999999)},
        {(uint64_t)INT64_MIN, (uint64_t)(-INT64_C(9223372037)),
         UINT64_C(145224192), UINT64_C(145224)},
        {(uint64_t)(INT64_MIN + INT64_C(1)),
         (uint64_t)(-INT64_C(9223372037)),
         UINT64_C(145224193), UINT64_C(145224)},
        {(uint64_t)INT64_MAX, UINT64_C(9223372036),
         UINT64_C(854775807), UINT64_C(854775)}
    };
    size_t i;

    _Static_assert(ARRAY_COUNT(cases) == ORACLE_SANITY_CASES,
                   "The twelve explicit oracle checks must remain present.");
    for (i = 0; i < ARRAY_COUNT(cases); ++i) {
        struct oracle_pair got;
        if (!oracle_pair_for_bits(cases[i].input_bits, &got) ||
            got.seconds_bits != cases[i].seconds_bits ||
            got.normalized_nanoseconds != cases[i].nanoseconds ||
            got.normalized_nanoseconds / UINT64_C(1000) !=
                cases[i].microseconds) {
            (void)fprintf(stderr, "ORACLE_SANITY_FAILURE index=%zu\n", i);
            return 0;
        }
    }
    return 1;
}

static void put_u64_le(uint8_t *destination, uint64_t value)
{
    size_t i;
    for (i = 0; i < 8; ++i) {
        destination[i] = (uint8_t)(value & UINT64_C(255));
        value >>= 8;
    }
}

/* Vary every initialized byte using only defined unsigned arithmetic. */
static uint8_t initial_byte(uint64_t bits, uint64_t vector_index, size_t at)
{
    uint64_t mixed = bits ^
        ((vector_index + UINT64_C(1)) * UINT64_C(0x9e3779b97f4a7c15));
    mixed ^= (uint64_t)at * UINT64_C(0xbf58476d1ce4e5b9);
    return (uint8_t)(mixed >> ((at & 7U) * 8U));
}

static int test_one_call(const char *group, uint64_t bits,
                         uint64_t vector_index, size_t export_index,
                         size_t length, size_t skew,
                         const struct oracle_pair *pair,
                         struct counters *counts)
{
    _Alignas(16) uint8_t storage[STORAGE_BYTES];
    uint8_t expected[STORAGE_BYTES];
    const struct conversion *conversion = &conversions[export_index];
    const size_t output_at = PREFIX_BYTES + skew;
    const uint32_t expected_status = length < 16 ? UINT32_C(2) : UINT32_C(0);
    uint32_t actual_status;
    uint64_t call_index;
    size_t first_bad = sizeof(storage);
    size_t i;

    if (length > CAPACITY_BYTES || skew > MAX_SKEW ||
        output_at + CAPACITY_BYTES + SUFFIX_BYTES > sizeof(storage)) {
        (void)fprintf(stderr, "INTERNAL_ALLOCATION_SHAPE_FAILURE\n");
        return 0;
    }

    /*
     * The pointer is always inside this actual allocated array, including
     * length zero.  The advertised view is never larger than its storage.
     * Both minimum 32-byte canaries and the unused capacity are compared.
     */
    for (i = 0; i < sizeof(storage); ++i)
        storage[i] = initial_byte(bits, vector_index, i);
    memcpy(expected, storage, sizeof(storage));
    if (length >= 16) {
        put_u64_le(expected + output_at, pair->seconds_bits);
        put_u64_le(expected + output_at + 8,
                   pair->normalized_nanoseconds / conversion->subsecond_scale);
    }

    call_index = counts->calls++;
    ++counts->calls_per_export[export_index];
    if (length < 16)
        ++counts->short_calls;
    else
        ++counts->success_calls;

    /* Exactly one ordinary typed target call for this finite test case. */
    actual_status = conversion->function(storage + output_at, length, bits);

    for (i = 0; i < sizeof(storage); ++i) {
        if (storage[i] != expected[i]) {
            first_bad = i;
            break;
        }
    }
    if (actual_status != expected_status || first_bad != sizeof(storage)) {
        (void)fprintf(
            stderr,
            "NS_TIME_PAIR_MISMATCH group=%s export=%s vector=%" PRIu64
            " call=%" PRIu64 " bits=0x%016" PRIx64
            " length=%zu skew=%zu expected_status=%" PRIu32
            " actual_status=%" PRIu32 "\n",
            group, conversion->name, vector_index, call_index, bits, length,
            skew, expected_status, actual_status);
        if (first_bad != sizeof(storage)) {
            (void)fprintf(
                stderr,
                "FIRST_BYTE_MISMATCH allocation_offset=%zu output_offset=%zu"
                " expected=0x%02x actual=0x%02x\n",
                first_bad, output_at, (unsigned int)expected[first_bad],
                (unsigned int)storage[first_bad]);
        }
        return 0;
    }
    return 1;
}

static int test_vector(const char *group, uint64_t bits, struct counters *counts)
{
    struct oracle_pair pair;
    uint64_t vector_index;
    size_t export_index;
    size_t length_index;
    size_t skew_index;

    if (counts->vectors >= EXPECTED_VECTORS ||
        !oracle_pair_for_bits(bits, &pair)) {
        (void)fprintf(stderr, "INTERNAL_VECTOR_OR_ORACLE_FAILURE group=%s\n",
                      group);
        return 0;
    }
    vector_index = counts->vectors++;
    for (export_index = 0; export_index < ARRAY_COUNT(conversions);
         ++export_index) {
        for (length_index = 0; length_index < ARRAY_COUNT(lengths);
             ++length_index) {
            for (skew_index = 0; skew_index < ARRAY_COUNT(skews); ++skew_index) {
                if (!test_one_call(group, bits, vector_index, export_index,
                                   lengths[length_index], skews[skew_index],
                                   &pair, counts))
                    return 0;
            }
        }
    }
    return 1;
}

static uint64_t splitmix64_next(uint64_t *state)
{
    uint64_t value;
    *state += UINT64_C(0x9e3779b97f4a7c15);
    value = *state;
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31);
}

static int run_vectors(struct counters *counts)
{
    static const int64_t fixed[] = {
        INT64_MIN,
        INT64_MIN + INT64_C(1),
        INT64_MIN + INT64_C(999),
        INT64_MIN + INT64_C(1000),
        INT64_MIN + INT64_C(1000000000),
        -INT64_C(2000000001),
        -INT64_C(2000000000),
        -INT64_C(1999999999),
        -INT64_C(1000001001),
        -INT64_C(1000000001),
        -INT64_C(1000000000),
        -INT64_C(999999999),
        -INT64_C(1000001),
        -INT64_C(1000000),
        -INT64_C(1001),
        -INT64_C(1000),
        -INT64_C(999),
        -INT64_C(1),
        INT64_C(0),
        INT64_C(1),
        INT64_C(999),
        INT64_C(1000),
        INT64_C(1001),
        INT64_C(999999999),
        INT64_C(1000000000),
        INT64_C(1000000001),
        INT64_C(2000000000),
        INT64_MAX - INT64_C(1000000000),
        INT64_MAX - INT64_C(1000),
        INT64_MAX - INT64_C(999),
        INT64_MAX - INT64_C(1),
        INT64_MAX
    };
    static const int64_t second_centers[] = {
        -INT64_C(9223372036), -INT64_C(4294967296),
        -INT64_C(2147483648), -INT64_C(1024),
        -INT64_C(2), -INT64_C(1), INT64_C(0),
        INT64_C(1), INT64_C(2), INT64_C(1024),
        INT64_C(2147483647), INT64_C(4294967296), INT64_C(9223372036)
    };
    static const int64_t second_offsets[] = {
        -INT64_C(1000001), -INT64_C(1001), -INT64_C(1000),
        -INT64_C(999), -INT64_C(1), INT64_C(0), INT64_C(1),
        INT64_C(999), INT64_C(1000), INT64_C(1001), INT64_C(1000001)
    };
    uint64_t random_state = UINT64_C(0x4e535f54494d4550);
    size_t i;
    size_t j;
    unsigned int bit;

    _Static_assert(ARRAY_COUNT(fixed) == FIXED_VECTORS,
                   "Fixed-vector count must match its inventory.");
    _Static_assert(ARRAY_COUNT(second_centers) == SECOND_CENTERS,
                   "Second-center count must match its inventory.");
    _Static_assert(ARRAY_COUNT(second_offsets) == SECOND_OFFSETS,
                   "Second-offset count must match its inventory.");

    for (i = 0; i < ARRAY_COUNT(fixed); ++i)
        if (!test_vector("fixed", (uint64_t)fixed[i], counts))
            return 0;

    for (i = 0; i < ARRAY_COUNT(second_centers); ++i) {
        for (j = 0; j < ARRAY_COUNT(second_offsets); ++j) {
            const oracle_int value =
                (oracle_int)second_centers[i] * (oracle_int)1000000000 +
                (oracle_int)second_offsets[j];
            if (value < (oracle_int)INT64_MIN ||
                value > (oracle_int)INT64_MAX) {
                (void)fprintf(stderr, "INTERNAL_SECOND_BOUNDARY_RANGE_FAILURE\n");
                return 0;
            }
            if (!test_vector("second-boundary", (uint64_t)value, counts))
                return 0;
        }
    }

    for (i = 0; i < ENDPOINT_STEPS; ++i) {
        const uint64_t distance = (uint64_t)i;
        if (!test_vector("endpoint-low",
                         (UINT64_C(1) << 63) + distance, counts) ||
            !test_vector("endpoint-high",
                         (uint64_t)INT64_MAX - distance, counts))
            return 0;
    }

    for (bit = 0; bit < PATTERN_BITS; ++bit) {
        const uint64_t one = UINT64_C(1) << bit;
        if (!test_vector("one-bit", one, counts) ||
            !test_vector("one-bit-complement", ~one, counts) ||
            !test_vector("low-bit-run", one - UINT64_C(1), counts) ||
            !test_vector("high-bit-run",
                         UINT64_MAX - (one - UINT64_C(1)), counts))
            return 0;
    }

    for (i = 0; i < RANDOM_VECTORS; ++i)
        if (!test_vector("splitmix64", splitmix64_next(&random_state), counts))
            return 0;

    return 1;
}

int main(void)
{
    struct counters counts = {0};
    const uint64_t endian_value = UINT64_C(1);
    uint8_t endian_first = 0;

    memcpy(&endian_first, &endian_value, sizeof(endian_first));
    if (endian_first != 1) {
        (void)fprintf(stderr, "UNSUPPORTED_BYTE_ORDER\n");
        return EXIT_FAILURE;
    }
    if (!check_oracle_sanity() || !run_vectors(&counts))
        return EXIT_FAILURE;

    if (counts.vectors != EXPECTED_VECTORS ||
        counts.calls != EXPECTED_CALLS ||
        counts.short_calls != EXPECTED_SHORT_CALLS ||
        counts.success_calls != EXPECTED_SUCCESS_CALLS ||
        counts.calls_per_export[0] != EXPECTED_CALLS / 2 ||
        counts.calls_per_export[1] != EXPECTED_CALLS / 2) {
        (void)fprintf(stderr, "INTERNAL_FINAL_INVENTORY_FAILURE\n");
        return EXIT_FAILURE;
    }

    if (printf(
            "{\"status\":\"PASS_FINITE_NS_TIME_PAIR\","
            "\"vectors\":%" PRIu64 ",\"calls\":%" PRIu64
            ",\"short_calls\":%" PRIu64 ",\"success_calls\":%" PRIu64
            ",\"calls_per_export\":[%" PRIu64 ",%" PRIu64 "],"
            "\"oracle_sanity_cases\":12,\"exports\":2,\"alignments\":3,"
            "\"oracle\":\"signed_i128_floor_division\","
            "\"full_s64_exhaustive\":false}\n",
            counts.vectors, counts.calls, counts.short_calls,
            counts.success_calls, counts.calls_per_export[0],
            counts.calls_per_export[1]) < 0 ||
        fflush(stdout) == EOF) {
        (void)fprintf(stderr, "SUMMARY_OUTPUT_FAILURE\n");
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

