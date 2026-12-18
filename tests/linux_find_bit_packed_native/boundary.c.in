/* SPDX-License-Identifier: GPL-2.0-or-later */
/* SOURCE-ONLY focused packed-byte ABI entry; no invocation is claimed. */
#define _GNU_SOURCE
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern uint64_t native_linux_find_first_bit_packed(const unsigned char *, uint64_t, uint64_t);
extern uint64_t native_linux_find_first_zero_bit_packed(const unsigned char *, uint64_t, uint64_t);
extern uint64_t native_linux_find_next_bit_packed(const unsigned char *, uint64_t, uint64_t, uint64_t);
extern uint64_t native_linux_find_next_zero_bit_packed(const unsigned char *, uint64_t, uint64_t, uint64_t);

struct packed_case {
    uint64_t size, offset;
    unsigned char fill, last;
    uint64_t expected[4];
};
static const struct packed_case cases[] = {
    {0, 0, 0, 0, {0, 0, 0, 0}},
    {1, 0, 0, 0, {1, 0, 1, 0}},
    {7, 0, 0, 128, {7, 0, 7, 0}},
    {8, 7, 0, 128, {7, 0, 7, 8}},
    {16, 15, 0, 128, {15, 0, 15, 16}},
    {24, 23, 0, 128, {23, 0, 23, 24}},
    {32, 31, 0, 128, {31, 0, 31, 32}},
    {40, 39, 0, 128, {39, 0, 39, 40}},
    {48, 47, 0, 128, {47, 0, 47, 48}},
    {56, 55, 0, 128, {55, 0, 55, 56}},
    {57, 56, 0, 2, {57, 0, 57, 56}},
    {63, 62, 0, 128, {63, 0, 63, 62}},
    {64, 63, 0, 128, {63, 0, 63, 64}},
    {65, 63, 0, 1, {64, 0, 64, 63}},
    {65, 64, 0, 128, {65, 0, 65, 64}},
    {65, 64, 255, 254, {0, 64, 65, 64}},
    {65, 64, 255, 127, {0, 65, 64, 65}},
    {65, 0, 255, 0, {0, 64, 0, 64}},
    {71, 70, 0, 64, {70, 0, 70, 71}},
    {72, 71, 0, 128, {71, 0, 71, 72}},
    {120, 119, 0, 128, {119, 0, 119, 120}},
    {121, 120, 0, 1, {120, 0, 120, 121}},
    {127, 126, 0, 128, {127, 0, 127, 126}},
    {128, 127, 0, 128, {127, 0, 127, 128}},
    {129, 127, 0, 1, {128, 0, 128, 127}},
    {129, 128, 255, 254, {0, 128, 129, 128}}
};
static void require(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "packed find-bit boundary refusal: %s\n", message);
        exit(1);
    }
}
int main(void) {
    long page_value = sysconf(_SC_PAGESIZE);
    require(page_value >= 4096 && page_value <= 65536, "bounded page size");
    size_t page = (size_t)page_value;
    unsigned char *mapping = mmap(NULL, page * 3, PROT_NONE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(mapping != MAP_FAILED, "guard mapping");
    puts("FIND_BIT_PACKED_BOUNDARY_V1");
    for (size_t row = 0; row < sizeof(cases) / sizeof(cases[0]); ++row) {
        const struct packed_case *test = &cases[row];
        size_t bytes = (size_t)(test->size / 8 + (test->size % 8 != 0));
        unsigned char before[17];
        require(bytes <= sizeof(before), "fixed finite row extent");
        require(mprotect(mapping + page, page, PROT_READ | PROT_WRITE) == 0, "fixture write phase");
        memset(mapping + page, 0xa5, page);
        unsigned char *bitmap = mapping + 2 * page - bytes;
        if (bytes) {
            memset(bitmap, test->fill, bytes);
            bitmap[bytes - 1] = test->last;
            memcpy(before, bitmap, bytes);
        }
        require(mprotect(mapping + page, page, PROT_READ) == 0, "immutable exact tail");
        uint64_t actual[4] = {
            native_linux_find_first_bit_packed(bitmap, bytes, test->size),
            native_linux_find_first_zero_bit_packed(bitmap, bytes, test->size),
            native_linux_find_next_bit_packed(bitmap, bytes, test->size, test->offset),
            native_linux_find_next_zero_bit_packed(bitmap, bytes, test->size, test->offset)
        };
        for (unsigned int lane = 0; lane < 4; ++lane)
            require(actual[lane] == test->expected[lane], "literal expected result");
        require(!bytes || memcmp(bitmap, before, bytes) == 0, "immutable input bytes");
        printf("ROW,%zu,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
               row, actual[0], actual[1], actual[2], actual[3]);
    }
    /* All eight calls receive a genuinely inaccessible pointer and extent zero. */
    unsigned char *never_read = mapping;
    require(native_linux_find_first_bit_packed(never_read, 0, 0) == 0, "empty first set");
    require(native_linux_find_first_zero_bit_packed(never_read, 0, 0) == 0, "empty first zero");
    require(native_linux_find_next_bit_packed(never_read, 0, 63, 63) == 63, "equal set offset");
    require(native_linux_find_next_zero_bit_packed(never_read, 0, 63, 63) == 63, "equal zero offset");
    require(native_linux_find_next_bit_packed(never_read, 0, 65, UINT64_MAX) == 65, "max set offset");
    require(native_linux_find_next_zero_bit_packed(never_read, 0, 65, UINT64_MAX) == 65, "max zero offset");
    require(native_linux_find_next_bit_packed(never_read, 0, 64, 65) == 64, "past set offset");
    require(native_linux_find_next_zero_bit_packed(never_read, 0, 64, 65) == 64, "past zero offset");
    require(munmap(mapping, page * 3) == 0, "guard release");
    puts("DONE,26,8,112");
    return 0;
}
