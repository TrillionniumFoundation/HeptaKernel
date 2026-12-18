/* SPDX-License-Identifier: GPL-2.0 */
/* Finite basic-reciprocal fixture. Source only until an explicit native run. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_reciprocal_reference.h"

extern uint64_t native_linux_reciprocal_value_packed(uint32_t);
extern uint32_t native_linux_reciprocal_divide_packed(uint32_t, uint64_t);
_Static_assert(sizeof(unsigned __int128) * CHAR_BIT == 128, "wide descriptor oracle");

static const uint32_t boundary[] = {
    UINT32_C(0),UINT32_C(1),UINT32_C(2),UINT32_C(3),UINT32_C(7),UINT32_C(15),
    UINT32_C(16),UINT32_C(255),UINT32_C(256),UINT32_C(65535),UINT32_C(65536),
    UINT32_C(0x7fffffff),UINT32_C(0x80000000),UINT32_C(0xfffffffd),
    UINT32_C(0xfffffffe),UINT32_MAX
};
static uint64_t constructor_calls, divide_calls, constructor_groups[6], divide_groups[6];
static uint64_t fingerprint = UINT64_C(14695981039346656037);
static uint64_t active_descriptor;
static uint32_t active_divisor;
static unsigned active_group;
static struct reciprocal_value active_reference;

static void fold(uint64_t word)
{
    for (unsigned k = 0; k < 8; ++k) {
        fingerprint ^= word & UINT64_C(255);
        fingerprint *= UINT64_C(1099511628211);
        word >>= 8;
    }
}
static uint64_t pack_reference(struct reciprocal_value value)
{
    return (uint64_t)value.m | ((uint64_t)value.sh1 << 32) |
           ((uint64_t)value.sh2 << 40);
}
static uint64_t descriptor_oracle(uint32_t divisor)
{
    uint64_t power = UINT64_C(1);
    unsigned length = 0;
    while (power < divisor) {
        power *= UINT64_C(2);
        ++length;
    }
    unsigned __int128 scale = (unsigned __int128)1 << (32 + length);
    unsigned __int128 magic = scale / divisor + 1;
    uint64_t multiplier = (uint64_t)(magic - ((unsigned __int128)1 << 32));
    if (length > 32 || multiplier == 0 || multiplier > UINT32_MAX) {
        fputs("descriptor oracle domain failure\n", stderr);
        exit(1);
    }
    uint64_t first = length ? UINT64_C(1) : UINT64_C(0);
    uint64_t second = length ? (uint64_t)(length - 1) : UINT64_C(0);
    return multiplier | (first << 32) | (second << 40);
}
static void begin(unsigned group, uint32_t divisor)
{
    if (!divisor || group >= 6) {
        fputs("fixture divisor/group domain violation\n", stderr);
        exit(1);
    }
    struct reciprocal_value original = reciprocal_value(divisor);
    uint64_t reference = pack_reference(original);
    uint64_t expected = descriptor_oracle(divisor);
    uint64_t actual = native_linux_reciprocal_value_packed(divisor);
    if (actual != expected || reference != expected || (actual >> 48) != 0) {
        fprintf(stderr, "descriptor mismatch case=%" PRIu64 " group=%u d=%08" PRIx32
                " actual=%016" PRIx64 " linux=%016" PRIx64
                " oracle=%016" PRIx64 "\n",
                constructor_calls, group, divisor, actual, reference, expected);
        exit(1);
    }
    active_descriptor = actual;
    active_divisor = divisor;
    active_group = group;
    active_reference = original;
    ++constructor_calls;
    ++constructor_groups[group];
    fold(group); fold(divisor); fold(actual);
}
static void one(unsigned group, uint32_t dividend)
{
    if (group >= 6 || group != active_group || active_divisor == 0) {
        fputs("fixture active descriptor violation\n", stderr);
        exit(1);
    }
    uint32_t expected = dividend / active_divisor;
    uint32_t reference = reciprocal_divide(dividend, active_reference);
    uint32_t actual = native_linux_reciprocal_divide_packed(dividend, active_descriptor);
    uint64_t lower = (uint64_t)actual * active_divisor;
    uint64_t upper = ((uint64_t)actual + 1) * active_divisor;
    if (actual != expected || reference != expected ||
        lower > dividend || (uint64_t)dividend >= upper) {
        fprintf(stderr, "divide mismatch case=%" PRIu64 " group=%u a=%08" PRIx32
                " d=%08" PRIx32 " descriptor=%016" PRIx64 " actual=%08" PRIx32
                " linux=%08" PRIx32 " oracle=%08" PRIx32 "\n",
                divide_calls, group, dividend, active_divisor, active_descriptor,
                actual, reference, expected);
        exit(1);
    }
    ++divide_calls;
    ++divide_groups[group];
    fold(dividend); fold(actual);
}
static uint32_t random_state = UINT32_C(0x6d2b79f5);
static uint32_t next_random(void)
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 17;
    random_state ^= random_state << 5;
    return random_state;
}
int main(void)
{
    for (uint32_t d = 1; d <= 255; ++d) {
        begin(0, d);
        for (uint32_t a = 0; a <= 255; ++a) one(0, a);
    }
    for (unsigned bit = 0; bit < 32; ++bit) {
        uint64_t power = UINT64_C(1) << bit;
        for (int delta = -1; delta <= 1; ++delta) {
            int64_t candidate = (int64_t)power + delta;
            if (candidate < 1 || (uint64_t)candidate > UINT32_MAX) continue;
            begin(1, (uint32_t)candidate);
            for (unsigned k = 0; k < sizeof(boundary)/sizeof(boundary[0]); ++k)
                one(1, boundary[k]);
        }
    }
    for (uint32_t d = 1; d <= 4095; ++d) {
        begin(2, d);
        uint32_t top = (UINT32_MAX / d) * d;
        const uint32_t values[6] = {d-1,d,d+1,top-1,top,UINT32_MAX};
        for (unsigned k = 0; k < 6; ++k) one(2, values[k]);
    }
    for (unsigned k = 0; k < 4096; ++k) {
        uint32_t d = next_random();
        if (!d) d = 1;
        begin(3, d);
        for (unsigned j = 0; j < 8; ++j) one(3, next_random());
    }
    for (uint32_t k = 0; k < 4096; ++k) {
        uint32_t d = UINT32_MAX - k;
        begin(4, d);
        const uint32_t values[4] = {UINT32_C(0),d-1,d,UINT32_MAX};
        for (unsigned j = 0; j < 4; ++j) one(4, values[j]);
    }
    for (unsigned bit = 0; bit < 32; ++bit) {
        begin(5, UINT32_C(1) << bit);
        for (uint32_t a = 0; a < 4096; ++a) one(5, a);
    }
    static const uint64_t expected_constructor_groups[6] = {255,95,4095,4096,4096,32};
    static const uint64_t expected_divide_groups[6] = {65280,1520,24570,32768,16384,131072};
    if (constructor_calls != UINT64_C(12669) || divide_calls != UINT64_C(271594) ||
        fingerprint != UINT64_C(0x20d05087fc26698a) ||
        random_state != UINT32_C(0x42c37578)) {
        fputs("fixture count, fingerprint or PRNG mismatch\n", stderr);
        return 1;
    }
    for (unsigned k = 0; k < 6; ++k)
        if (constructor_groups[k] != expected_constructor_groups[k] ||
            divide_groups[k] != expected_divide_groups[k]) {
            fputs("fixture group count mismatch\n", stderr);
            return 1;
        }
    printf("{\"schema\":\"heptakernel.linux-reciprocal-native.v1\","
           "\"status\":\"NATIVE_NUMERIC_PASS\",\"constructor_calls\":%" PRIu64
           ",\"divide_calls\":%" PRIu64 ",\"hia_calls\":%" PRIu64
           ",\"linux_constructor_calls\":%" PRIu64 ",\"linux_divide_calls\":%" PRIu64
           ",\"descriptor_oracle_checks\":%" PRIu64 ",\"division_oracle_checks\":%" PRIu64
           ",\"interval_checks\":%" PRIu64 ",\"constructor_groups\":[%" PRIu64
           ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64
           "],\"divide_groups\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64
           ",%" PRIu64 ",%" PRIu64 "],\"fingerprint\":\"%016" PRIx64 "\"}\n",
           constructor_calls, divide_calls, constructor_calls + divide_calls,
           constructor_calls, divide_calls, constructor_calls, divide_calls,
           divide_calls * UINT64_C(2), constructor_groups[0], constructor_groups[1],
           constructor_groups[2], constructor_groups[3], constructor_groups[4], constructor_groups[5],
           divide_groups[0], divide_groups[1], divide_groups[2], divide_groups[3],
           divide_groups[4], divide_groups[5], fingerprint);
    return ferror(stdout) ? 1 : 0;
}
