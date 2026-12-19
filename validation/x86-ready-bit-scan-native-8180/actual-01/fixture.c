// SPDX-License-Identifier: GPL-2.0-only
/*
 * Finite ordinary scalar test of the HIA ready selector and its retained fls64
 * provider. The oracle enumerates circular distance without bit isolation.
 * This executable performs no interrupt handling, task switch or guest work.
 */
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#if !defined(__linux__) || !defined(__x86_64__) || !defined(__LP64__)
#error "Linux x86-64 System V LP64 is required."
#endif
_Static_assert(CHAR_BIT == 8 && sizeof(uint64_t) == 8, "Exact unsigned word ABI.");
extern uint64_t native_x86_ready_choose_bit_scan(
    uint64_t ready, uint64_t count, uint64_t current);

enum { GROUPS=9, EXPECTED_CALLS=345052, EXPECTED_CYCLES=7100 };
enum { G_SMALL_VALID=0, G_SMALL_INVALID=1, G_CAPACITY=2, G_UPPER_BITS=3,
       G_BAD_COUNTS=4, G_BAD_CURSOR=5, G_ONE_BIT=6, G_RANDOM=7, G_CYCLES=8 };
static const uint64_t expected_groups[GROUPS] = {
    UINT64_C(90114), UINT64_C(16380), UINT64_C(14560),
    UINT64_C(2016), UINT64_C(100), UINT64_C(512),
    UINT64_C(178880), UINT64_C(16384), UINT64_C(26106)
};
struct counters {
    uint64_t calls, selected, idle, invalid, cycles;
    uint64_t groups[GROUPS];
};

static uint64_t reference(uint64_t ready, uint64_t count, uint64_t current)
{
    uint64_t step;
    if (count == 0 || count > 64 || current >= count)
        return UINT64_C(65);
    if (count < 64 && (ready >> count) != 0)
        return UINT64_C(65);
    for (step = 1; step <= count; ++step) {
        uint64_t index = current + step; /* at most 127 */
        if (index >= count)
            index -= count;
        if (((ready >> index) & UINT64_C(1)) != 0)
            return index;
    }
    return UINT64_C(64);
}

static uint64_t width_mask(uint64_t count)
{
    return count == 64 ? UINT64_MAX : (UINT64_C(1) << count) - UINT64_C(1);
}

static int check(unsigned int group, uint64_t ready, uint64_t count,
                 uint64_t current, struct counters *totals, uint64_t *result)
{
    const uint64_t expected = reference(ready, count, current);
    const uint64_t ordinal = totals->calls++;
    const uint64_t actual = native_x86_ready_choose_bit_scan(ready, count, current);
    if (group >= GROUPS || actual != expected) {
        (void)fprintf(stderr,
            "READY_SELECTOR_MISMATCH group=%u ordinal=%" PRIu64
            " mask=0x%016" PRIx64 " count=%" PRIu64 " current=%" PRIu64
            " expected=%" PRIu64 " actual=%" PRIu64 "\n",
            group, ordinal, ready, count, current, expected, actual);
        return 0;
    }
    ++totals->groups[group];
    if (actual < 64)
        ++totals->selected;
    else if (actual == 64)
        ++totals->idle;
    else
        ++totals->invalid;
    if (result != NULL)
        *result = actual;
    return 1;
}

static uint64_t random_word(uint64_t *state)
{
    uint64_t value;
    *state += UINT64_C(0x9e3779b97f4a7c15);
    value = *state;
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31);
}

static unsigned int bit_count(uint64_t value)
{
    unsigned int result = 0;
    while (value != 0) {
        result += (unsigned int)(value & UINT64_C(1));
        value >>= 1;
    }
    return result;
}

static int cases(struct counters *totals)
{
    uint64_t count, mask, current, bit;
    size_t i, j, k;
    uint64_t state = UINT64_C(0x8180e20079ee83ea);

    for (count = 1; count <= 12; ++count) {
        const uint64_t end = UINT64_C(1) << count;
        for (mask = 0; mask < end; ++mask) {
            for (current = 0; current < count; ++current)
                if (!check(G_SMALL_VALID, mask, count, current, totals, NULL))
                    return 0;
            if (!check(G_SMALL_INVALID, mask, count, count, totals, NULL) ||
                !check(G_SMALL_INVALID, mask, count, UINT64_MAX, totals, NULL))
                return 0;
        }
    }
    for (count = 1; count <= 64; ++count) {
        const uint64_t full = width_mask(count);
        const uint64_t top = UINT64_C(1) << (count - 1);
        const uint64_t masks[] = {0, full, 1, top, full ^ UINT64_C(1),
                                  full ^ top, UINT64_MAX};
        const uint64_t cursor_masks[] = {0, 1, full, UINT64_MAX};
        for (current = 0; current < count; ++current) {
            for (i = 0; i < sizeof(masks) / sizeof(masks[0]); ++i)
                if (!check(G_CAPACITY, masks[i], count, current, totals, NULL))
                    return 0;
            if (count < 64 &&
                !check(G_UPPER_BITS, UINT64_C(1) << count,
                       count, current, totals, NULL))
                return 0;
            for (bit = 0; bit < count; ++bit) {
                const uint64_t one = UINT64_C(1) << bit;
                if (!check(G_ONE_BIT, one, count, current, totals, NULL) ||
                    !check(G_ONE_BIT, full ^ one, count, current, totals, NULL))
                    return 0;
            }
        }
        for (i = 0; i < sizeof(cursor_masks) / sizeof(cursor_masks[0]); ++i)
            if (!check(G_BAD_CURSOR, cursor_masks[i], count, count, totals, NULL) ||
                !check(G_BAD_CURSOR, cursor_masks[i], count, UINT64_MAX, totals, NULL))
                return 0;
    }
    {
        static const uint64_t counts[] = {0, 65, 66, 127, UINT64_MAX};
        static const uint64_t masks[] = {0, 1, UINT64_MAX, UINT64_C(1) << 63};
        static const uint64_t cursors[] = {0, 1, 63, 64, UINT64_MAX};
        for (i = 0; i < sizeof(counts) / sizeof(counts[0]); ++i)
            for (j = 0; j < sizeof(masks) / sizeof(masks[0]); ++j)
                for (k = 0; k < sizeof(cursors) / sizeof(cursors[0]); ++k)
                    if (!check(G_BAD_COUNTS, masks[j], counts[i], cursors[k], totals, NULL))
                        return 0;
    }
    for (i = 0; i < 4096; ++i) {
        const uint64_t n = (random_word(&state) & UINT64_C(63)) + UINT64_C(1);
        const uint64_t raw = random_word(&state);
        const uint64_t bounded = raw & width_mask(n);
        const uint64_t cursor = random_word(&state) % n;
        if (!check(G_RANDOM, bounded, n, cursor, totals, NULL) ||
            !check(G_RANDOM, raw, n, cursor, totals, NULL) ||
            !check(G_RANDOM, bounded, n, n, totals, NULL) ||
            !check(G_RANDOM, bounded, n, UINT64_MAX, totals, NULL))
            return 0;
    }

    for (count = 1; count <= 8; ++count) {
        const uint64_t end = UINT64_C(1) << count;
        for (mask = 1; mask < end; ++mask) {
            const unsigned int members = bit_count(mask);
            for (current = 0; current < count; ++current) {
                uint64_t cursor = current, first_selected = 0;
                unsigned int cycle, step;
                for (cycle = 0; cycle < 2; ++cycle) {
                    uint64_t visited = 0;
                    for (step = 0; step < members; ++step) {
                        uint64_t next;
                        if (!check(G_CYCLES, mask, count, cursor, totals, &next))
                            return 0;
                        if (next >= count ||
                            (visited & (UINT64_C(1) << next)) != 0)
                            return 0;
                        if (step == 0) {
                            if (cycle == 0)
                                first_selected = next;
                            else if (next != first_selected)
                                return 0;
                        }
                        visited |= UINT64_C(1) << next;
                        cursor = next;
                    }
                    if (visited != mask)
                        return 0;
                    ++totals->cycles;
                }
            }
        }
    }
    return 1;
}

int main(void)
{
    struct counters totals = {0};
    unsigned int i;
    uint64_t sum = 0;
    if (!cases(&totals))
        return EXIT_FAILURE;
    for (i = 0; i < GROUPS; ++i) {
        if (totals.groups[i] != expected_groups[i]) {
            (void)fprintf(stderr, "GROUP_INVENTORY_FAILURE group=%u\n", i);
            return EXIT_FAILURE;
        }
        sum += totals.groups[i];
    }
    if (totals.calls != EXPECTED_CALLS || sum != totals.calls ||
        totals.selected + totals.idle + totals.invalid != totals.calls ||
        totals.cycles != EXPECTED_CYCLES) {
        (void)fprintf(stderr, "FINAL_INVENTORY_FAILURE\n");
        return EXIT_FAILURE;
    }
    if (printf("{\"status\":\"PASS_FINITE_READY_CHOOSE_BIT_SCAN\","
               "\"calls\":%" PRIu64 ",\"selected\":%" PRIu64
               ",\"idle\":%" PRIu64 ",\"invalid\":%" PRIu64
               ",\"complete_cycles\":%" PRIu64 ",\"groups\":[",
               totals.calls, totals.selected, totals.idle, totals.invalid,
               totals.cycles) < 0)
        return EXIT_FAILURE;
    for (i = 0; i < GROUPS; ++i)
        if (printf("%s%" PRIu64, i == 0 ? "" : ",", totals.groups[i]) < 0)
            return EXIT_FAILURE;
    if (printf("],\"whole_scheduler_qualified\":false}\n") < 0 ||
        fflush(stdout) == EOF)
        return EXIT_FAILURE;
    return EXIT_SUCCESS;
}
