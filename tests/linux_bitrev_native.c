/* SPDX-License-Identifier: GPL-2.0-only */
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "linux_bitrev_reference.h"

_Static_assert(CHAR_BIT == 8 && sizeof(unsigned long) == 8 &&
               sizeof(uint32_t) == 4 && sizeof(uint64_t) == 8,
               "x86-64 LP64 scalar carrier");
/* Deliberately inspect the entire native return carrier. The HIA ABI is
 * u32 -> u32; bitrev8/16 are widened adapters, not Linux u8/u16 C symbols. */
extern uint64_t native_linux_bitrev8(uint32_t);
extern uint64_t native_linux_bitrev16(uint32_t);
extern uint64_t native_linux_bitrev32(uint32_t);
typedef uint64_t (*native_bitrev)(uint32_t);
static native_bitrev const functions[3] = {
    native_linux_bitrev8, native_linux_bitrev16, native_linux_bitrev32
};
static const unsigned widths[3] = {8, 16, 32};
static uint64_t attempts, primary_cases, involution_calls, oracle_calls;
static uint64_t oracle_bit_positions, linux_reference_calls, constant_cases;
static uint64_t per_width[3];
static unsigned active_width;
static uint32_t active_input;

static void fail(const char *what, uint64_t expected, uint64_t actual)
{
    fprintf(stderr, "bitrev fixture: %s width=%u input=%08" PRIx32
        " primary=%" PRIu64 " expected=%016" PRIx64
        " actual=%016" PRIx64 "\n", what, active_width, active_input,
        primary_cases, expected, actual);
    exit(1);
}

/* Independent bit-position definition. No table or grouped-swap network. */
static uint32_t position_oracle(uint32_t value, unsigned width)
{
    uint32_t out = 0;
    for (unsigned i = 0; i < width; ++i)
        out |= ((value >> i) & UINT32_C(1)) << (width - 1 - i);
    ++oracle_calls;
    oracle_bit_positions += width;
    return out;
}

static uint32_t width_mask(unsigned width)
{
    return width == 32 ? UINT32_MAX : (UINT32_C(1) << width) - 1;
}

static void check_reference(uint32_t expected, uint32_t actual)
{
    ++linux_reference_calls;
    if (actual != expected) fail("complete original Linux reference", expected, actual);
}

static void check_case(unsigned variant, uint32_t input)
{
    active_width = widths[variant];
    active_input = input;
    uint32_t expected = position_oracle(input, active_width);
    volatile uint32_t dynamic_input = input;
    if (variant == 0) {
        check_reference(expected, generic___bitrev8((u8)input));
        check_reference(expected, __constant_bitrev8(input));
        check_reference(expected, bitrev8(dynamic_input));
    } else if (variant == 1) {
        check_reference(expected, generic___bitrev16((u16)input));
        check_reference(expected, __constant_bitrev16(input));
        check_reference(expected, bitrev16(dynamic_input));
    } else {
        /* This exact original macro uses u32 throughout. Never call the
         * generic32 expression whose promoted u16 is signed before << 16. */
        check_reference(expected, __constant_bitrev32(input));
    }
    uint64_t actual = functions[variant](input);
    ++attempts;
    ++primary_cases;
    ++per_width[variant];
    if (actual != expected) fail("native value and whole u32 carrier", expected, actual);

    uint64_t restored = functions[variant]((uint32_t)actual);
    ++attempts;
    ++involution_calls;
    uint32_t narrowed = input & width_mask(active_width);
    if (restored != narrowed) fail("involution and exact narrowing", narrowed, restored);
}

static void check_constant(unsigned width, uint32_t input, uint32_t actual)
{
    active_width = width;
    active_input = input;
    check_reference(position_oracle(input, width), actual);
    ++constant_cases;
}

int main(void)
{
    /* Literal public 8/16 macros and literal unsigned 32 macro. */
    check_constant(8, 0, bitrev8(0));
    check_constant(8, 1, bitrev8(1));
    check_constant(8, 0x80, bitrev8(0x80));
    check_constant(8, 0xff, bitrev8(0xff));
    check_constant(8, 0xa5, bitrev8(0xa5));
    check_constant(8, 0x3c, bitrev8(0x3c));
    check_constant(16, 0, bitrev16(0));
    check_constant(16, 1, bitrev16(1));
    check_constant(16, 0x8000, bitrev16(0x8000));
    check_constant(16, 0xffff, bitrev16(0xffff));
    check_constant(16, 0x1234, bitrev16(0x1234));
    check_constant(16, 0xa55a, bitrev16(0xa55a));
    check_constant(32, 0, __constant_bitrev32(0));
    check_constant(32, 1, __constant_bitrev32(1));
    check_constant(32, UINT32_C(0x80000000), __constant_bitrev32(UINT32_C(0x80000000)));
    check_constant(32, UINT32_MAX, __constant_bitrev32(UINT32_MAX));
    check_constant(32, UINT32_C(0x01234567), __constant_bitrev32(UINT32_C(0x01234567)));
    check_constant(32, UINT32_C(0x89abcdef), __constant_bitrev32(UINT32_C(0x89abcdef)));

    for (uint32_t value = 0; value < 256; ++value) check_case(0, value);
    for (uint32_t value = 0; value < 65536; ++value) check_case(1, value);

    static const uint32_t upper8[7] = {
        UINT32_C(0x00000100), UINT32_C(0x00010000), UINT32_C(0x01000000),
        UINT32_C(0x80000000), UINT32_C(0xffff0000), UINT32_C(0xffffff00),
        UINT32_C(0xa5a5a500)
    };
    for (unsigned h = 0; h < 7; ++h)
        for (uint32_t low = 0; low < 256; ++low)
            check_case(0, upper8[h] | low);
    static const uint32_t upper16[4] = {
        UINT32_C(0x00010000), UINT32_C(0x80000000),
        UINT32_C(0xffff0000), UINT32_C(0xa5a50000)
    };
    for (unsigned h = 0; h < 4; ++h)
        for (uint32_t low = 0; low < 65536; ++low)
            check_case(1, upper16[h] | low);

    static const uint32_t boundary32[16] = {
        0, 1, UINT32_MAX, UINT32_C(0x80000000), UINT32_C(0x7fffffff),
        UINT32_C(0xaaaaaaaa), UINT32_C(0x55555555), UINT32_C(0x01020304),
        UINT32_C(0x01234567), UINT32_C(0x89abcdef), UINT32_C(0xff00ff00),
        UINT32_C(0x00ff00ff), UINT32_C(0xf0f0f0f0), UINT32_C(0x0f0f0f0f),
        UINT32_C(0x0000ffff), UINT32_C(0xffff0000)
    };
    for (unsigned b = 0; b < 16; ++b) check_case(2, boundary32[b]);
    for (unsigned bit = 0; bit < 32; ++bit) {
        uint32_t one = UINT32_C(1) << bit;
        check_case(2, one);
        check_case(2, ~one);
        check_case(2, one - 1);
    }
    uint32_t random = UINT32_C(0x6d2b79f5);
    for (unsigned i = 0; i < 65536; ++i) {
        random ^= random << 13;
        random ^= random >> 17;
        random ^= random << 5;
        check_case(2, random);
    }

    if (per_width[0] != 2048 || per_width[1] != 327680 || per_width[2] != 65648 ||
        primary_cases != 395376 || involution_calls != 395376 || attempts != 790752 ||
        oracle_calls != 395394 || oracle_bit_positions != 7360336 ||
        linux_reference_calls != 1054850 || constant_cases != 18)
        fail("fixture accounting", 790752, attempts);
    printf("{\"status\":\"PASS\",\"exports\":3,\"primary_cases\":%" PRIu64
        ",\"width8_cases\":%" PRIu64 ",\"width16_cases\":%" PRIu64
        ",\"width32_cases\":%" PRIu64 ",\"involution_calls\":%" PRIu64
        ",\"attempts\":%" PRIu64 ",\"oracle_calls\":%" PRIu64
        ",\"oracle_bit_positions\":%" PRIu64 ",\"linux_reference_calls\":%" PRIu64
        ",\"constant_cases\":%" PRIu64
        ",\"generic32_calls\":0,\"new_guest_entries\":0}\n",
        primary_cases, per_width[0], per_width[1], per_width[2], involution_calls,
        attempts, oracle_calls, oracle_bit_positions, linux_reference_calls, constant_cases);
    return 0;
}
