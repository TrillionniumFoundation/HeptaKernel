#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "linux_bitmap_shift_reference.h"

_Static_assert(sizeof(size_t) == 8, "x86-64 borrowed-view ABI");
_Static_assert(sizeof(unsigned int) == 4, "Linux unsigned int width");

extern uint32_t native_linux_bitmap_shift_left_inplace_packed(
    uint8_t *, size_t, uint32_t, uint32_t);
extern uint32_t native_linux_bitmap_shift_right_inplace_packed(
    uint8_t *, size_t, uint32_t, uint32_t);
typedef uint32_t (*shift_function)(uint8_t *, size_t, uint32_t, uint32_t);
static const shift_function functions[2] = {
    native_linux_bitmap_shift_left_inplace_packed,
    native_linux_bitmap_shift_right_inplace_packed
};

struct totals {
    uint64_t calls, matrix_calls, controls, success, invalid_shift, short_view;
    uint64_t empty, full_shift, zero_shift, dirty_tail, extra_capacity;
    uint64_t bytes_checked, oracle_bits, linux_calls, linux_bits;
};
static struct totals total;
static uint8_t *mapping, *body, *before, *expected;
static unsigned long *reference_words;
static size_t page_size, body_size, mapping_size;
static uint32_t current_nbits, current_shift;
static unsigned int current_direction, current_pattern, current_layout;

static void fail(const char *what)
{
    fprintf(stderr, "FAIL %s call=%" PRIu64 " nbits=%" PRIu32
            " shift=%" PRIu32 " direction=%u pattern=%u layout=%u errno=%d\n",
            what, total.calls, current_nbits, current_shift, current_direction,
            current_pattern, current_layout, errno);
    exit(1);
}

static uint32_t expected_status(uint32_t nbits, uint32_t shift, size_t capacity)
{
    if (nbits == 0)
        return 0;
    if (shift > nbits)
        return 1;
    if (capacity < ((uint64_t)nbits + 7) / 8)
        return 2;
    return 0;
}

static unsigned int bit(const uint8_t *bytes, uint64_t position)
{
    return (bytes[position / 8] >> (position % 8)) & 1U;
}

/* Independent per-bit semantics: all reads use the immutable pre-call image. */
static void oracle(uint8_t *destination, const uint8_t *original,
                   uint32_t nbits, uint32_t shift, unsigned int direction)
{
    memset(destination, 0, ((uint64_t)nbits + 7) / 8);
    for (uint64_t i = 0; i < nbits; ++i) {
        unsigned int value = 0;
        if (direction == 0) {
            if (i >= shift)
                value = bit(original, i - shift);
        } else if (i + shift < nbits) {
            value = bit(original, i + shift);
        }
        destination[i / 8] |= (uint8_t)(value << (i % 8));
    }
}

/* Compare meaningful bits only; generic Linux left-shift padding is unspecified. */
static void linux_comparison(const uint8_t *original, const uint8_t *wanted,
                            uint32_t nbits, uint32_t shift, unsigned int direction)
{
    if (nbits == 0 || shift >= nbits)
        return;
    size_t bytes = (size_t)(((uint64_t)nbits + 7) / 8);
    size_t words = (size_t)(((uint64_t)nbits + 63) / 64);
    memset(reference_words, 0xa5, words * sizeof(*reference_words));
    memcpy(reference_words, original, bytes);
    if (direction == 0)
        reference_bitmap_shift_left(reference_words, reference_words, shift, nbits);
    else
        reference_bitmap_shift_right(reference_words, reference_words, shift, nbits);
    for (uint64_t i = 0; i < nbits; ++i)
        if (((reference_words[i / 64] >> (i % 64)) & 1UL) != bit(wanted, i))
            fail("pinned Linux reference disagrees with independent bit oracle");
    ++total.linux_calls;
    total.linux_bits += nbits;
}

static uint8_t pattern_byte(size_t index, uint32_t nbits, unsigned int pattern)
{
    if (pattern == 0)
        return 0;
    if (pattern == 1)
        return 255;
    return (uint8_t)(0xa5U ^ (uint32_t)(index * 73U) ^ (nbits >> 3));
}

static void record_status(uint32_t actual, uint32_t wanted)
{
    if (actual != wanted)
        fail("status or zero/shift/extent priority mismatch");
    if (actual == 0)
        ++total.success;
    else if (actual == 1)
        ++total.invalid_shift;
    else if (actual == 2)
        ++total.short_view;
    else
        fail("unexpected status");
}

static void matrix_case(uint32_t nbits, uint32_t shift, unsigned int pattern,
                        unsigned int layout, unsigned int direction)
{
    current_nbits = nbits;
    current_shift = shift;
    current_pattern = pattern;
    current_layout = layout;
    current_direction = direction;
    size_t required = (size_t)(((uint64_t)nbits + 7) / 8);
    size_t capacity = required;
    uint8_t *data;
    if (layout == 0) {
        data = body;
    } else if (layout == 1) {
        data = body + body_size - required;
    } else if (layout == 2) {
        data = body + 1;
        capacity += 13;
    } else {
        if (required == 0)
            fail("invalid fixture short layout");
        capacity = required - 1;
        data = body + body_size - capacity;
    }
    memset(body, 0xc3, body_size);
    size_t initialized = required < capacity ? required : capacity;
    for (size_t i = 0; i < initialized; ++i)
        data[i] = pattern_byte(i, nbits, pattern);
    if (pattern == 2 && required != 0 && initialized == required && nbits % 8)
        data[required - 1] |= (uint8_t)~((1U << (nbits % 8)) - 1U);
    memcpy(before, body, body_size);
    memcpy(expected, before, body_size);
    size_t offset = (size_t)(data - body);
    uint32_t wanted = expected_status(nbits, shift, capacity);
    if (wanted == 0 && nbits != 0) {
        oracle(expected + offset, before + offset, nbits, shift, direction);
        linux_comparison(before + offset, expected + offset, nbits, shift, direction);
        total.oracle_bits += nbits;
    }
    ++total.calls;
    ++total.matrix_calls;
    uint32_t actual = functions[direction](data, capacity, shift, nbits);
    record_status(actual, wanted);
    if (memcmp(body, expected, body_size) != 0)
        fail("whole writable image differs: bits/padding/outside/short-write");
    total.bytes_checked += body_size;
    if (wanted == 0) {
        if (nbits == 0)
            ++total.empty;
        if (nbits != 0 && shift == nbits)
            ++total.full_shift;
        if (shift == 0)
            ++total.zero_shift;
        if (nbits != 0 && nbits % 8 && pattern != 0)
            ++total.dirty_tail;
        if (layout == 2)
            ++total.extra_capacity;
    }
}

static void size_cases(uint32_t nbits)
{
    const uint32_t proposed[] = {
        0, 1, 7, 8, 9, 31, 32, 33, 63, 64, 65,
        nbits / 2, nbits == 0 ? 0 : nbits - 1, nbits, nbits + 1, UINT32_MAX
    };
    uint32_t shifts[sizeof(proposed) / sizeof(proposed[0])];
    size_t count = 0;
    for (size_t i = 0; i < sizeof(proposed) / sizeof(proposed[0]); ++i) {
        size_t j = 0;
        while (j < count && shifts[j] != proposed[i])
            ++j;
        if (j == count)
            shifts[count++] = proposed[i];
    }
    for (size_t i = 0; i < count; ++i)
        for (unsigned int pattern = 0; pattern < 3; ++pattern)
            for (unsigned int layout = 0; layout < (nbits == 0 ? 3U : 4U); ++layout)
                for (unsigned int direction = 0; direction < 2; ++direction)
                    matrix_case(nbits, shifts[i], pattern, layout, direction);
}

static void no_access_controls(void)
{
    const struct {
        uint32_t nbits, shift;
        size_t capacity;
        uint32_t status;
    } cases[] = {
        {0, 0, 0, 0},
        {0, 1, 0, 0},
        {0, UINT32_MAX, SIZE_MAX, 0},
        {1, 2, 0, 1},
        {1, UINT32_MAX, SIZE_MAX, 1},
        {65536, 65537, 0, 1},
        {UINT32_MAX - 1, UINT32_MAX, 0, 1},
        {1, 0, 0, 2},
        {1, 1, 0, 2},
        {64, 64, 0, 2},
        {65, 65, 8, 2},
        {UINT32_MAX, 0, ((size_t)1 << 29) - 1, 2},
        {UINT32_MAX, UINT32_MAX, ((size_t)1 << 29) - 1, 2},
        {UINT32_MAX, UINT32_MAX - 1, 0, 2}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        if (expected_status(cases[i].nbits, cases[i].shift, cases[i].capacity) != cases[i].status)
            fail("authored no-access fixture status");
        for (unsigned int pointer = 0; pointer < 2; ++pointer)
            for (unsigned int direction = 0; direction < 2; ++direction) {
                current_nbits = cases[i].nbits;
                current_shift = cases[i].shift;
                current_direction = direction;
                current_pattern = 3;
                current_layout = pointer + 4;
                ++total.calls;
                ++total.controls;
                record_status(functions[direction](pointer == 0 ? NULL : mapping,
                              cases[i].capacity, cases[i].shift, cases[i].nbits),
                              cases[i].status);
                if (cases[i].nbits == 0)
                    ++total.empty;
            }
    }
}

int main(void)
{
    long page = sysconf(_SC_PAGESIZE);
    if (page <= 0 || page > 65536)
        fail("unsupported host page size");
    page_size = (size_t)page;
    const size_t maximum_bytes = ((size_t)65537 + 7) / 8;
    body_size = (maximum_bytes + 16 + page_size - 1) / page_size * page_size;
    mapping_size = body_size + 2 * page_size;
    mapping = mmap(NULL, mapping_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED)
        fail("guard mapping");
    body = mapping + page_size;
    if (mprotect(body, body_size, PROT_READ | PROT_WRITE) != 0)
        fail("writable guard interior");
    before = malloc(body_size);
    expected = malloc(body_size);
    reference_words = malloc(((size_t)65537 + 63) / 64 * sizeof(*reference_words));
    if (before == NULL || expected == NULL || reference_words == NULL)
        fail("finite fixture allocation");
    for (uint32_t nbits = 0; nbits <= 129; ++nbits)
        size_cases(nbits);
    const uint32_t larger[] = {
        255, 256, 257, 511, 512, 513, 4095, 4096, 4097, 65535, 65536, 65537
    };
    for (size_t i = 0; i < sizeof(larger) / sizeof(larger[0]); ++i)
        size_cases(larger[i]);
    no_access_controls();
    free(reference_words);
    free(expected);
    free(before);
    if (munmap(mapping, mapping_size) != 0)
        fail("guard unmap");
    printf("{\"status\":\"PASS\",\"calls\":%" PRIu64 ",\"matrix_calls\":%" PRIu64
           ",\"controls\":%" PRIu64 ",\"success\":%" PRIu64 ",\"invalid_shift\":%" PRIu64
           ",\"short_view\":%" PRIu64 ",\"empty\":%" PRIu64 ",\"full_shift\":%" PRIu64
           ",\"zero_shift\":%" PRIu64 ",\"dirty_tail\":%" PRIu64 ",\"extra_capacity\":%" PRIu64
           ",\"page_size\":%zu,\"body_bytes\":%zu,\"checked_bytes\":%" PRIu64
           ",\"oracle_bits\":%" PRIu64 ",\"pinned_linux_calls\":%" PRIu64
           ",\"pinned_linux_bits\":%" PRIu64 "}\n",
           total.calls, total.matrix_calls, total.controls, total.success,
           total.invalid_shift, total.short_view, total.empty, total.full_shift,
           total.zero_shift, total.dirty_tail, total.extra_capacity,
           page_size, body_size, total.bytes_checked, total.oracle_bits,
           total.linux_calls, total.linux_bits);
    return 0;
}
