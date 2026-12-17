/* SPDX-License-Identifier: GPL-2.0-only */
/* SOURCE_ONLY: native LP64 ABI test. No test has been run when authored.
 * The HIA object supplies the exact four Linux public names. The fixed original
 * Linux C file is compiled four times under renamed symbols; the BITS_PER_LONG
 * 32 variants are numerical branch checks on this LP64 host, not an ILP32 ABI.
 */
#include <stdint.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

_Static_assert(CHAR_BIT == 8, "8-bit bytes required");
_Static_assert(sizeof(unsigned int) == 4, "unsigned int must be 32 bits");
_Static_assert(sizeof(unsigned long) == 8, "LP64 unsigned long required");
_Static_assert(sizeof(uint64_t) == 8, "uint64_t must be 64 bits");

extern unsigned int __sw_hweight8(unsigned int);
extern unsigned int __sw_hweight16(unsigned int);
extern unsigned int __sw_hweight32(unsigned int);
extern unsigned long __sw_hweight64(uint64_t);

#define DECLARE_REFERENCE(prefix) \
    extern unsigned int prefix##_hweight8(unsigned int); \
    extern unsigned int prefix##_hweight16(unsigned int); \
    extern unsigned int prefix##_hweight32(unsigned int); \
    extern unsigned long prefix##_hweight64(uint64_t)

DECLARE_REFERENCE(linux_slow64);
DECLARE_REFERENCE(linux_fast64);
DECLARE_REFERENCE(linux_slow32);
DECLARE_REFERENCE(linux_fast32);

static uint64_t cases32, cases64, hia_calls, reference_calls;
static uint64_t digest = UINT64_C(1469598103934665603);

static unsigned int bit_sum(uint64_t word, unsigned int bits)
{
    unsigned int count = 0;
    for (unsigned int bit = 0; bit < bits; ++bit)
        count += (unsigned int)((word >> bit) & UINT64_C(1));
    return count;
}

static void record(uint64_t value)
{
    /* Explicit unsigned wrap is only a compact transcript checksum. */
    digest ^= value;
    digest *= UINT64_C(1099511628211);
}

static void mismatch(const char *name, uint64_t word, uint64_t got,
                     uint64_t expected)
{
    fprintf(stderr,
            "{\"status\":\"FAILED\",\"function\":\"%s\","
            "\"word_hex\":\"%016" PRIx64 "\",\"got\":%" PRIu64 ","
            "\"expected\":%" PRIu64 "}\n",
            name, word, got, expected);
    exit(1);
}

#define CHECK_REFERENCE32(prefix, word, a, b, c) do { \
    unsigned int r8 = prefix##_hweight8(word); \
    unsigned int r16 = prefix##_hweight16(word); \
    unsigned int r32 = prefix##_hweight32(word); \
    reference_calls += 3; \
    if (r8 != (a)) mismatch(#prefix "_hweight8", word, r8, a); \
    if (r16 != (b)) mismatch(#prefix "_hweight16", word, r16, b); \
    if (r32 != (c)) mismatch(#prefix "_hweight32", word, r32, c); \
} while (0)

static void check32(uint32_t word)
{
    const unsigned int e8 = bit_sum(word, 8);
    const unsigned int e16 = bit_sum(word, 16);
    const unsigned int e32 = bit_sum(word, 32);
    const unsigned int a = __sw_hweight8(word);
    const unsigned int b = __sw_hweight16(word);
    const unsigned int c = __sw_hweight32(word);
    hia_calls += 3;
    if (a != e8) mismatch("__sw_hweight8", word, a, e8);
    if (b != e16) mismatch("__sw_hweight16", word, b, e16);
    if (c != e32) mismatch("__sw_hweight32", word, c, e32);
    CHECK_REFERENCE32(linux_slow64, word, e8, e16, e32);
    CHECK_REFERENCE32(linux_fast64, word, e8, e16, e32);
    CHECK_REFERENCE32(linux_slow32, word, e8, e16, e32);
    CHECK_REFERENCE32(linux_fast32, word, e8, e16, e32);
    ++cases32;
    record(word);
    record((uint64_t)a | ((uint64_t)b << 8) | ((uint64_t)c << 16));
}

#define CHECK_REFERENCE64(prefix, word, expected) do { \
    unsigned long result = prefix##_hweight64(word); \
    ++reference_calls; \
    if ((uint64_t)result != (expected)) \
        mismatch(#prefix "_hweight64", word, (uint64_t)result, expected); \
} while (0)

static void check64(uint64_t word)
{
    const unsigned int expected = bit_sum(word, 64);
    const unsigned long got = __sw_hweight64(word);
    ++hia_calls;
    if ((uint64_t)got != expected)
        mismatch("__sw_hweight64", word, (uint64_t)got, expected);
    CHECK_REFERENCE64(linux_slow64, word, expected);
    CHECK_REFERENCE64(linux_fast64, word, expected);
    CHECK_REFERENCE64(linux_slow32, word, expected);
    CHECK_REFERENCE64(linux_fast32, word, expected);
    ++cases64;
    record(word);
    record((uint64_t)got);
}

static uint64_t next_word(uint64_t *state)
{
    /* Fixed unsigned arithmetic generator. It is not a reference oracle. */
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static unsigned int negative_controls(void)
{
    unsigned int found = 0;
    if ((bit_sum(UINT64_C(255), 8) & 7U) != bit_sum(UINT64_C(255), 8))
        ++found;
    if ((bit_sum(UINT64_C(65535), 16) & 15U) != bit_sum(UINT64_C(65535), 16))
        ++found;
    if (bit_sum(UINT64_C(4294967296), 32) != bit_sum(UINT64_C(4294967296), 64))
        ++found;
    /* At input 0x80000000, its only byte counter is 1 in byte 3.
     * Wrong repeated-one multiplier 0x01010100 erases that retained column. */
    const uint32_t wrong = (UINT32_C(0x01000000) * UINT32_C(0x01010100)) >> 24;
    if (wrong != bit_sum(UINT64_C(2147483648), 32))
        ++found;
    if (found != 4)
        mismatch("negative_controls", 0, found, 4);
    return found;
}

int main(void)
{
    static const uint32_t upper_patterns[] = {
        UINT32_C(0), UINT32_C(0xffff0000), UINT32_C(0xaaaa0000),
        UINT32_C(0x55550000), UINT32_C(0x80000000), UINT32_C(0x12340000)
    };
    static const uint64_t boundaries[] = {
        UINT64_C(0), UINT64_MAX, UINT64_C(1), UINT64_C(2), UINT64_C(3),
        UINT64_C(0x00000000ffffffff), UINT64_C(0xffffffff00000000),
        UINT64_C(0x0000000100000000), UINT64_C(0x8000000000000000),
        UINT64_C(0x7fffffffffffffff), UINT64_C(0xaaaaaaaaaaaaaaaa),
        UINT64_C(0x5555555555555555), UINT64_C(0x0101010101010101),
        UINT64_C(0x8080808080808080), UINT64_C(0x0f0f0f0f0f0f0f0f),
        UINT64_C(0xf0f0f0f0f0f0f0f0)
    };
    for (uint32_t low = 0; low < UINT32_C(65536); ++low) {
        for (unsigned int p = 0; p < sizeof upper_patterns / sizeof upper_patterns[0]; ++p) {
            uint32_t word = low | upper_patterns[p];
            check32(word);
        }
        check64(((uint64_t)low << 48) | ((uint64_t)low << 16) |
                UINT64_C(0x0000ffff00000000));
    }
    for (unsigned int bit = 0; bit < 64; ++bit) {
        const uint64_t word = UINT64_C(1) << bit;
        check64(word);
        check64(~word);
        check32((uint32_t)word);
        check32((uint32_t)~word);
    }
    for (unsigned int i = 0; i < sizeof boundaries / sizeof boundaries[0]; ++i) {
        check64(boundaries[i]);
        check32((uint32_t)boundaries[i]);
        check32((uint32_t)(boundaries[i] >> 32));
    }
    uint64_t state = UINT64_C(0x8180d1087e74c93b);
    for (unsigned int i = 0; i < 100000; ++i) {
        const uint64_t word = next_word(&state);
        check64(word);
        check32((uint32_t)word);
        check32((uint32_t)(word >> 32));
    }
    const unsigned int negatives = negative_controls();
    if (cases32 != UINT64_C(593376) || cases64 != UINT64_C(165680) ||
        hia_calls != UINT64_C(1945808) || reference_calls != UINT64_C(7783232))
        mismatch("fixed_case_accounting", cases32, hia_calls, UINT64_C(1945808));
    if (printf("{\"schema\":\"heptakernel.linux-sw-hweight-native-abi.v1\","
               "\"status\":\"NATIVE_ABI_PASS\",\"data_model\":\"LP64\","
               "\"cases32\":%" PRIu64 ",\"cases64\":%" PRIu64 ","
               "\"hia_calls\":%" PRIu64 ",\"reference_calls\":%" PRIu64 ","
               "\"negative_controls_detected\":%u,\"checksum_hex\":\"%016" PRIx64 "\","
               "\"ILP32_native_ABI_qualified\":false,\"kernel_runtime_qualified\":false}\n",
               cases32, cases64, hia_calls, reference_calls, negatives, digest) < 0)
        return 2;
    return fflush(stdout) == 0 ? 0 : 2;
}
