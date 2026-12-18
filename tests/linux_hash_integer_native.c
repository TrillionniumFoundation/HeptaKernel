/* SPDX-License-Identifier: GPL-2.0-only */
/* Finite source fixture; expected data is not an observed HIA result. */
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_hash_integer_reference.h"

extern uint32_t native_linux_hash_32_mix(uint32_t value);

/* Machine-return observer for the fixed x86-64 object: capture all of RAX.
 * The logical HIA export remains u32 -> u32. This GNU asm alias widens only
 * the fixture's observation, so dirty upper return bits cannot be hidden. */
extern uint64_t observed_native_linux_hash_32_mix(uint32_t value)
    __asm__("native_linux_hash_32_mix");
extern uint64_t native_linux_hash_32_checked(uint32_t value, uint32_t bits);
extern uint64_t native_linux_hash_64_generic_checked(uint64_t value, uint32_t bits);

_Static_assert(CHAR_BIT == 8, "eight-bit bytes");
_Static_assert(sizeof(uint32_t) == 4 && sizeof(uint64_t) == 8, "scalar widths");
_Static_assert(sizeof(unsigned long) == 8 && sizeof(unsigned int) == 4, "LP64");
#define INVALID_STATUS UINT64_C(4294967296)

static const uint32_t edge32[] = {
    UINT32_C(0x00000000),
    UINT32_C(0x00000001),
    UINT32_C(0x00000002),
    UINT32_C(0x00000003),
    UINT32_C(0x00000007),
    UINT32_C(0x0000000f),
    UINT32_C(0x00000010),
    UINT32_C(0x0000001f),
    UINT32_C(0x00000020),
    UINT32_C(0x0000003f),
    UINT32_C(0x00000040),
    UINT32_C(0x000000ff),
    UINT32_C(0x00000100),
    UINT32_C(0x0000ffff),
    UINT32_C(0x00010000),
    UINT32_C(0x7fffffff),
    UINT32_C(0x80000000),
    UINT32_C(0x80000001),
    UINT32_C(0xfffffffe),
    UINT32_C(0xffffffff),
    UINT32_C(0x55555555),
    UINT32_C(0xaaaaaaaa),
    UINT32_C(0x61c88647),
    UINT32_C(0x9e3779b9)
};

static const uint64_t edge64[] = {
    UINT64_C(0x0000000000000000),
    UINT64_C(0x0000000000000001),
    UINT64_C(0x0000000000000002),
    UINT64_C(0x0000000000000003),
    UINT64_C(0x0000000000000007),
    UINT64_C(0x000000000000000f),
    UINT64_C(0x0000000000000010),
    UINT64_C(0x000000000000001f),
    UINT64_C(0x0000000000000020),
    UINT64_C(0x000000000000003f),
    UINT64_C(0x0000000000000040),
    UINT64_C(0x00000000000000ff),
    UINT64_C(0x0000000000000100),
    UINT64_C(0x000000000000ffff),
    UINT64_C(0x0000000000010000),
    UINT64_C(0x00000000ffffffff),
    UINT64_C(0x0000000100000000),
    UINT64_C(0x0000000100000001),
    UINT64_C(0x7fffffffffffffff),
    UINT64_C(0x8000000000000000),
    UINT64_C(0x8000000000000001),
    UINT64_C(0xfffffffffffffffe),
    UINT64_C(0xffffffffffffffff),
    UINT64_C(0x5555555555555555),
    UINT64_C(0xaaaaaaaaaaaaaaaa),
    UINT64_C(0x61c8864680b583eb),
    UINT64_C(0x9e3779b97f4a7c15)
};

static const uint32_t invalid32[] = {
    UINT32_C(0),
    UINT32_C(33),
    UINT32_C(34),
    UINT32_C(63),
    UINT32_C(64),
    UINT32_C(65),
    UINT32_C(255),
    UINT32_C(256),
    UINT32_C(2147483647),
    UINT32_C(2147483648),
    UINT32_C(4294967295)
};

static const uint32_t invalid64[] = {
    UINT32_C(0),
    UINT32_C(65),
    UINT32_C(66),
    UINT32_C(127),
    UINT32_C(128),
    UINT32_C(255),
    UINT32_C(256),
    UINT32_C(2147483647),
    UINT32_C(2147483648),
    UINT32_C(4294967294),
    UINT32_C(4294967295)
};


struct counters {
    uint64_t returns, raw32, checked32, checked64;
    uint64_t valid32, invalid32, valid64, invalid64;
    uint64_t linux_defined, adapter_invalid, wide64, truncating64;
};
static struct counters count;
static uint64_t groups[4];
static unsigned group;
static uint64_t fingerprint = UINT64_C(0xcbf29ce484222325);
static uint64_t rng = UINT64_C(0x686173682d763031);
static const uint64_t expected_groups[4] = {3081, 262144, 15744, 198656};
static const uint64_t expected_group_fingerprints[4] = {
    UINT64_C(0xa73d06d7c14ac20c), UINT64_C(0x38a15bbc79d2cc40),
    UINT64_C(0x4b40441db395a43a), UINT64_C(0x5436f0118631dc59)
};

static void failure(const char *stage, uint32_t kind, uint64_t value,
                    uint32_t bits, uint64_t actual, uint64_t reference,
                    uint64_t oracle)
{
    fprintf(stderr,
            "hash-integer failure stage=%s group=%u ordinal=%" PRIu64
            " group_ordinal=%" PRIu64 " kind=%" PRIu32
            " value=0x%016" PRIx64 " bits=%" PRIu32
            " actual=0x%016" PRIx64 " reference=0x%016" PRIx64
            " oracle=0x%016" PRIx64 "\n",
            stage, group, count.returns + 1, group < 4 ? groups[group] + 1 : 0,
            kind, value, bits, actual, reference, oracle);
    exit(1);
}

struct oracle_result { uint32_t value; unsigned discarded; };

/* Only 16x16 products and a carry: every accumulator is below 2^34. */
static struct oracle_result limb_window(uint64_t value, uint32_t width,
                                       uint32_t shift)
{
    static const uint32_t factor32[4] = {0x8647, 0x61c8, 0, 0};
    static const uint32_t factor64[4] = {0x83eb, 0x80b5, 0x8646, 0x61c8};
    const uint32_t *factor = width == 32 ? factor32 : factor64;
    uint32_t input[4] = {0, 0, 0, 0}, product[4] = {0, 0, 0, 0};
    const uint32_t words = width / 16;
    uint64_t carry = 0;
    struct oracle_result result = {0, 0};

    if ((width != 32 && width != 64) || shift >= width)
        failure("oracle-domain", 0, value, shift, width, 0, 0);
    for (uint32_t i = 0; i < words; ++i)
        input[i] = (uint32_t)((value >> (16 * i)) & UINT64_C(65535));
    for (uint32_t k = 0; k < words; ++k) {
        uint64_t total = carry;
        for (uint32_t i = 0; i <= k; ++i)
            total += (uint64_t)input[i] * factor[k - i];
        if (total >= (UINT64_C(1) << 34))
            failure("oracle-carry", 0, value, shift, total, 0, 0);
        product[k] = (uint32_t)(total & UINT64_C(65535));
        carry = total >> 16;
    }
    for (uint32_t j = 0; j < 32 && shift + j < width; ++j) {
        const uint32_t at = shift + j;
        const uint32_t bit = (product[at / 16] >> (at % 16)) & UINT32_C(1);
        result.value |= bit << j;
    }
    for (uint32_t at = shift + 32; at < width; ++at)
        result.discarded |= (product[at / 16] >> (at % 16)) & UINT32_C(1);
    return result;
}

static void fingerprint_word(uint64_t word)
{
    fingerprint = (fingerprint ^ word) * UINT64_C(1099511628211);
}


static uint64_t negative_controls;

static void negative_control(const char *name, uint64_t expected, uint64_t wrong)
{
    if (expected == wrong) {
        fprintf(stderr, "hash-integer negative control not rejected: %s"
                " value=0x%016" PRIx64 "\n", name, expected);
        exit(1);
    }
    ++negative_controls;
}

/* These five controls call no HIA entry and never form an invalid C shift. */
static void check_negative_controls(void)
{
    negative_control("wrong-mix32-factor", limb_window(1, 32, 0).value,
                     UINT32_C(0x61c88646));
    negative_control("bits-used-as-shift", limb_window(1, 32, 31).value,
                     UINT32_C(0x61c88647) >> 1);
    negative_control("hash64-narrow-before-shift", limb_window(1, 64, 32).value,
                     ((uint64_t)(uint32_t)UINT64_C(0x61c8864680b583eb)) >> 32);
    negative_control("hash64-omitted-u32-return", limb_window(1, 64, 0).value,
                     UINT64_C(0x61c8864680b583eb));
    negative_control("invalid-status-aliased-zero",
                     linux_reference_hash_64_generic_checked(1, 0), 0);
    if (negative_controls != 5) {
        fprintf(stderr, "hash-integer negative control count failure\n");
        exit(1);
    }
}

static void observe(uint32_t kind, uint64_t value, uint32_t bits)
{
    const uint32_t width = kind == 3 ? 64 : 32;
    const int valid = kind == 1 || (bits >= 1 && bits <= width);
    struct oracle_result independent = {0, 0};
    uint64_t oracle = INVALID_STATUS, reference, actual;

    if (group >= 4 || kind < 1 || kind > 3 ||
        (kind != 3 && value > UINT32_MAX) || (kind == 1 && bits != 0))
        failure("fixture-domain", kind, value, bits, 0, 0, 0);
    if (valid) {
        independent = limb_window(value, width, kind == 1 ? 0 : width - bits);
        oracle = independent.value;
    }
    if (kind == 1) {
        reference = linux_reference_hash_32_mix((uint32_t)value);
        actual = observed_native_linux_hash_32_mix((uint32_t)value);
    } else if (kind == 2) {
        reference = linux_reference_hash_32_checked((uint32_t)value, bits);
        actual = native_linux_hash_32_checked((uint32_t)value, bits);
    } else {
        reference = linux_reference_hash_64_generic_checked(value, bits);
        actual = native_linux_hash_64_generic_checked(value, bits);
    }
    if (actual != reference || actual != oracle)
        failure("three-way-result", kind, value, bits, actual, reference, oracle);
    if ((valid && actual > UINT32_MAX) || (!valid && actual != INVALID_STATUS))
        failure("status-encoding", kind, value, bits, actual, reference, oracle);

    ++count.returns;
    ++groups[group];
    if (kind == 1) ++count.raw32;
    else if (kind == 2) ++count.checked32;
    else ++count.checked64;
    if (valid) {
        ++count.linux_defined;
        if (kind == 2) ++count.valid32;
        if (kind == 3) {
            ++count.valid64;
            if (bits > 32) {
                ++count.wide64;
                count.truncating64 += independent.discarded != 0;
            }
        }
    } else {
        ++count.adapter_invalid;
        if (kind == 2) ++count.invalid32;
        else ++count.invalid64;
    }
    fingerprint_word(kind);
    fingerprint_word(value);
    fingerprint_word(bits);
    fingerprint_word(actual);
}

static void end_group(void)
{
    if (group >= 4 || groups[group] != expected_groups[group] ||
        fingerprint != expected_group_fingerprints[group]) {
        fprintf(stderr,
                "hash-integer group failure group=%u calls=%" PRIu64
                " expected_calls=%" PRIu64 " fingerprint=%016" PRIx64
                " expected_fingerprint=%016" PRIx64 "\n",
                group, group < 4 ? groups[group] : 0,
                group < 4 ? expected_groups[group] : 0, fingerprint,
                group < 4 ? expected_group_fingerprints[group] : 0);
        exit(1);
    }
    ++group;
}

#define REQUIRE_COUNT(field, expected) do { \
    if (count.field != UINT64_C(expected)) { \
        fprintf(stderr, "hash-integer count failure %s=%" PRIu64 \
                " expected=%" PRIu64 "\n", #field, count.field, UINT64_C(expected)); \
        exit(1); \
    } \
} while (0)

int main(void)
{
    check_negative_controls();
    for (size_t i = 0; i < sizeof(edge32) / sizeof(edge32[0]); ++i) {
        const uint32_t value = edge32[i];
        observe(1, value, 0);
        for (uint32_t bits = 1; bits <= 32; ++bits) observe(2, value, bits);
        for (size_t k = 0; k < sizeof(invalid32) / sizeof(invalid32[0]); ++k)
            observe(2, value, invalid32[k]);
    }
    for (size_t i = 0; i < sizeof(edge64) / sizeof(edge64[0]); ++i) {
        const uint64_t value = edge64[i];
        for (uint32_t bits = 1; bits <= 64; ++bits) observe(3, value, bits);
        for (size_t k = 0; k < sizeof(invalid64) / sizeof(invalid64[0]); ++k)
            observe(3, value, invalid64[k]);
    }
    end_group();

    for (uint32_t i = 0; i < UINT32_C(65536); ++i) {
        const uint64_t wide = i;
        observe(1, i, 0);
        observe(1, UINT32_MAX ^ i, 0);
        observe(2, (i << 16) | i, 1 + i % 32);
        observe(3, (wide << 48) | (wide << 32) | (wide << 16) | wide, 1 + i % 64);
    }
    end_group();

    for (uint32_t bit = 0; bit < 32; ++bit) {
        const uint32_t power = UINT32_C(1) << bit;
        const uint32_t values[3] = {power - UINT32_C(1), power, power + UINT32_C(1)};
        for (unsigned i = 0; i < 3; ++i) {
            observe(1, values[i], 0);
            for (uint32_t bits = 1; bits <= 32; ++bits) observe(2, values[i], bits);
            observe(2, values[i], bit % 2 ? 0 : 33);
        }
    }
    for (uint32_t bit = 0; bit < 64; ++bit) {
        const uint64_t power = UINT64_C(1) << bit;
        const uint64_t values[3] = {power - UINT64_C(1), power, power + UINT64_C(1)};
        for (unsigned i = 0; i < 3; ++i) {
            for (uint32_t bits = 1; bits <= 64; ++bits) observe(3, values[i], bits);
            observe(3, values[i], bit % 2 ? 0 : 65);
        }
    }
    end_group();

    for (uint32_t i = 0; i < UINT32_C(65536); ++i) {
        rng = rng * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
        const uint32_t low = (uint32_t)rng;
        observe(1, low, 0);
        observe(2, low, 1 + (uint32_t)((rng >> 32) & UINT64_C(31)));
        observe(3, rng, 1 + (uint32_t)((rng >> 40) & UINT64_C(63)));
        if (i % 64 == 0) {
            const uint32_t bad = (uint32_t)(rng >> 32) | UINT32_C(0x80000000);
            observe(2, low, bad);
            observe(3, rng, bad);
        }
    }
    end_group();

    REQUIRE_COUNT(returns, 479625);
    REQUIRE_COUNT(raw32, 196728);
    REQUIRE_COUNT(checked32, 136296);
    REQUIRE_COUNT(checked64, 146601);
    REQUIRE_COUNT(valid32, 134912);
    REQUIRE_COUNT(invalid32, 1384);
    REQUIRE_COUNT(valid64, 145088);
    REQUIRE_COUNT(invalid64, 1513);
    REQUIRE_COUNT(linux_defined, 476728);
    REQUIRE_COUNT(adapter_invalid, 2897);
    REQUIRE_COUNT(wide64, 72606);
    REQUIRE_COUNT(truncating64, 70232);
    if (group != 4 || rng != UINT64_C(0x5e3e9dd33e9f3031) ||
        fingerprint != UINT64_C(0x5436f0118631dc59)) {
        fprintf(stderr, "hash-integer final state failure groups=%u"
                " rng=%016" PRIx64 " fingerprint=%016" PRIx64 "\n",
                group, rng, fingerprint);
        return 1;
    }

    printf("{\"status\":\"PASS\",\"returns\":%" PRIu64
           ",\"raw32\":%" PRIu64 ",\"checked32\":%" PRIu64
           ",\"checked64\":%" PRIu64 ",\"linux_defined\":%" PRIu64
           ",\"adapter_invalid\":%" PRIu64 ",\"valid32\":%" PRIu64
           ",\"invalid32\":%" PRIu64 ",\"valid64\":%" PRIu64
           ",\"invalid64\":%" PRIu64 ",\"wide64\":%" PRIu64
           ",\"truncating64\":%" PRIu64
           ",\"negative_controls\":%" PRIu64
           ",\"groups\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "]"
           ",\"fingerprint\":\"%016" PRIx64
           "\",\"rng_final\":\"%016" PRIx64 "\"}\n",
           count.returns, count.raw32, count.checked32, count.checked64,
           count.linux_defined, count.adapter_invalid, count.valid32,
           count.invalid32, count.valid64, count.invalid64,
           count.wide64, count.truncating64, negative_controls, groups[0], groups[1], groups[2],
           groups[3], fingerprint, rng);
    return 0;
}
