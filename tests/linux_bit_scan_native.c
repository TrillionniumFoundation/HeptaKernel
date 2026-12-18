/* SPDX-License-Identifier: GPL-2.0 */
/* SOURCE_ONLY fixture. Compile and native execution require a separate request. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_bit_scan_reference.h"

extern uint32_t native_linux_ffs(uint32_t word);
extern uint32_t native_linux_fls(uint32_t word);
extern uint32_t native_linux_fls64(uint64_t word);

static uint64_t fingerprint = UINT64_C(14695981039346656037);
static uint64_t u32_cases, u64_cases, u32_groups[4], u64_groups[4];
static uint64_t random_state = UINT64_C(0x243f6a8885a308d3);

static void fold(uint64_t word)
{
    for (unsigned int byte = 0; byte < 8; byte++) {
        fingerprint ^= word & UINT64_C(255);
        fingerprint *= UINT64_C(1099511628211);
        word >>= 8;
    }
}

static uint32_t oracle_ffs32(uint32_t word)
{
    if (word == 0)
        return 0;
    uint32_t position = 1;
    while (word % UINT32_C(2) == 0) {
        word /= UINT32_C(2);
        position++;
    }
    return position;
}

static uint32_t oracle_fls32(uint32_t word)
{
    uint32_t count = 0;
    while (word != 0) {
        word /= UINT32_C(2);
        count++;
    }
    return count;
}

static uint32_t oracle_fls64(uint64_t word)
{
    uint32_t count = 0;
    while (word != 0) {
        word /= UINT64_C(2);
        count++;
    }
    return count;
}

static void compare_result(const char *operation, uint64_t word,
                           uint32_t actual, uint32_t reference, uint32_t oracle)
{
    if (actual != reference || actual != oracle) {
        fprintf(stderr, "%s word=%016" PRIx64 " actual=%" PRIu32
                " reference=%" PRIu32 " oracle=%" PRIu32 "\n",
                operation, word, actual, reference, oracle);
        exit(1);
    }
}

static void one32(unsigned int group, uint32_t word)
{
    uint32_t first = native_linux_ffs(word);
    uint32_t last = native_linux_fls(word);
    compare_result("ffs32", word, first, linux_reference_ffs(word), oracle_ffs32(word));
    compare_result("fls32", word, last, linux_reference_fls(word), oracle_fls32(word));
    fold(UINT64_C(32)); fold(group); fold(word); fold(first); fold(last);
    u32_groups[group]++;
    u32_cases++;
}

static void one64(unsigned int group, uint64_t word)
{
    uint32_t last = native_linux_fls64(word);
    compare_result("fls64", word, last, linux_reference_fls64(word), oracle_fls64(word));
    fold(UINT64_C(64)); fold(group); fold(word); fold(last);
    u64_groups[group]++;
    u64_cases++;
}

static uint64_t next_random(void)
{
    random_state ^= random_state << 13;
    random_state ^= random_state >> 7;
    random_state ^= random_state << 17;
    return random_state;
}

static unsigned int numeric_negative_controls(void)
{
    enum operation { FIRST32, LAST32, LAST64 };
    static const struct {
        enum operation operation;
        uint64_t word;
        uint32_t expected, wrong;
    } controls[] = {
        { FIRST32, UINT64_C(0), 0, 1 },
        { LAST32, UINT64_C(0), 0, 1 },
        { LAST64, UINT64_C(0), 0, 1 },
        { FIRST32, UINT64_C(0x80000000), 32, 31 },
        { LAST32, UINT64_C(0x80000000), 32, 31 },
        { LAST64, UINT64_C(0x8000000000000000), 64, 63 },
        { FIRST32, UINT64_C(0x80000001), 1, 32 },
        { LAST64, UINT64_C(0x7fffffffffffffff), 63, 64 }
    };
    unsigned int rejected = 0;
    for (unsigned int i = 0; i < sizeof(controls) / sizeof(controls[0]); i++) {
        uint32_t expected;
        if (controls[i].operation == FIRST32)
            expected = oracle_ffs32((uint32_t)controls[i].word);
        else if (controls[i].operation == LAST32)
            expected = oracle_fls32((uint32_t)controls[i].word);
        else
            expected = oracle_fls64(controls[i].word);
        if (expected != controls[i].expected || expected == controls[i].wrong) {
            fprintf(stderr, "numeric negative control %u failed\n", i);
            exit(1);
        }
        rejected++;
    }
    return rejected;
}

int main(void)
{
    unsigned int rejected = numeric_negative_controls();
    for (uint32_t x = 0; x <= UINT32_C(65535); x++) {
        one32(0, x);
        one32(0, x << 16);
        one32(0, (uint32_t)~x);
        one64(0, (uint64_t)x);
        one64(0, (uint64_t)x << 16);
        one64(0, (uint64_t)x << 32);
        one64(0, (uint64_t)x << 48);
    }
    for (unsigned int b = 0; b < 32; b++) {
        uint32_t p = UINT32_C(1) << b;
        one32(1, p); one32(1, p - UINT32_C(1)); one32(1, p + UINT32_C(1));
    }
    for (unsigned int b = 0; b < 64; b++) {
        uint64_t p = UINT64_C(1) << b;
        one64(1, p); one64(1, p - UINT64_C(1)); one64(1, p + UINT64_C(1));
    }
    for (unsigned int i = 0; i < 32; i++)
        for (unsigned int j = i; j < 32; j++)
            one32(2, (UINT32_C(1) << i) | (UINT32_C(1) << j));
    for (unsigned int i = 0; i < 64; i++)
        for (unsigned int j = i; j < 64; j++)
            one64(2, (UINT64_C(1) << i) | (UINT64_C(1) << j));
    for (unsigned int k = 0; k < 8192; k++) {
        uint64_t word = next_random();
        one32(3, (uint32_t)word);
        one32(3, (uint32_t)(word >> 32));
        one64(3, word);
    }

    static const uint64_t expected_u32[4] = { 196608, 96, 528, 16384 };
    static const uint64_t expected_u64[4] = { 262144, 192, 2080, 8192 };
    for (unsigned int group = 0; group < 4; group++) {
        if (u32_groups[group] != expected_u32[group] ||
            u64_groups[group] != expected_u64[group]) {
            fprintf(stderr, "group %u count mismatch\n", group);
            return 1;
        }
    }
    uint64_t calls = UINT64_C(2) * u32_cases + u64_cases;
    if (u32_cases != UINT64_C(213616) || u64_cases != UINT64_C(272608) ||
        calls != UINT64_C(699840) || rejected != 8 ||
        random_state != UINT64_C(0xba114be8d6d145c5) ||
        fingerprint != UINT64_C(0x37dbcd9a437710f5)) {
        fprintf(stderr, "case, PRNG, control or fingerprint mismatch\n");
        return 1;
    }

    printf("{\"schema\":\"heptakernel.linux-bit-scan-native.v1\","
           "\"status\":\"NATIVE_NUMERIC_PASS\","
           "\"u32_cases\":%" PRIu64 ",\"u64_cases\":%" PRIu64 ","
           "\"hia_calls\":%" PRIu64 ",\"linux_reference_calls\":%" PRIu64 ","
           "\"math_oracle_checks\":%" PRIu64 ",\"arithmetic_negative_controls\":%u,"
           "\"u32_groups\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "],"
           "\"u64_groups\":[%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "],"
           "\"fingerprint\":\"%016" PRIx64 "\"}\n",
           u32_cases, u64_cases, calls, calls, calls, rejected,
           u32_groups[0], u32_groups[1], u32_groups[2], u32_groups[3],
           u64_groups[0], u64_groups[1], u64_groups[2], u64_groups[3], fingerprint);
    return 0;
}
