/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Finite native ABI observation; no kernel, ownership, SMP or boot activation. */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "linux_reference.inc"

_Static_assert(sizeof(unsigned long) == 8, "Linux LP64 unsigned long");
_Static_assert(sizeof(uint64_t) == 8 && CHAR_BIT == 8, "64-bit byte layout");

extern uint64_t _find_first_bit(const unsigned char *, uint64_t, uint64_t);
extern uint64_t _find_first_zero_bit(const unsigned char *, uint64_t, uint64_t);
extern uint64_t _find_next_bit(const unsigned char *, uint64_t, uint64_t, uint64_t);
extern uint64_t _find_next_zero_bit(const unsigned char *, uint64_t, uint64_t, uint64_t);

static uint64_t sequence = UINT64_C(0x6a09e667f3bcc909);
static unsigned long rows;
static unsigned long guard_rows;

static void require(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "find-bit native refusal at row %lu: %s\n", rows, message);
        exit(1);
    }
}
static uint64_t next_random(void) {
    sequence = sequence * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    return sequence;
}
static unsigned long oracle(const unsigned long *words, unsigned long size,
                            unsigned long offset, unsigned int wanted) {
    for (unsigned long position = offset; position < size; ++position) {
        unsigned int bit = (unsigned int)((words[position / 64] >> (position % 64)) & 1UL);
        if (bit == wanted)
            return position;
    }
    return size;
}
static void observe(const unsigned long *words, unsigned long size, unsigned long offset) {
    unsigned long count = (size + 63) / 64;
    unsigned char storage[288], before[288];
    require(count <= 32, "finite fixture shape");
    memset(storage, 0xa5, sizeof(storage));
    unsigned char *bitmap = storage + 8 + (rows & 1);
    for (unsigned long index = 0; index < count; ++index)
        for (unsigned long byte = 0; byte < 8; ++byte)
            bitmap[index * 8 + byte] = (unsigned char)(words[index] >> (8 * byte));
    memcpy(before, storage, sizeof(storage));
    uint64_t actual[4] = {
        _find_first_bit(bitmap, count * 8, size),
        _find_first_zero_bit(bitmap, count * 8, size),
        _find_next_bit(bitmap, count * 8, size, offset),
        _find_next_zero_bit(bitmap, count * 8, size, offset)
    };
    unsigned long original[4] = {
        reference_find_first_bit(words, size),
        reference_find_first_zero_bit(words, size),
        reference_find_next_bit(words, size, offset),
        reference_find_next_zero_bit(words, size, offset)
    };
    unsigned long expected[4] = {oracle(words, size, 0, 1), oracle(words, size, 0, 0),
                                 oracle(words, size, offset, 1), oracle(words, size, offset, 0)};
    for (unsigned int lane = 0; lane < 4; ++lane)
        require(actual[lane] == original[lane] && actual[lane] == expected[lane],
                "HIA/Linux/independent per-bit result mismatch");
    require(memcmp(before, storage, sizeof(storage)) == 0, "input or canary mutation");
    printf("ROW,%lu,%lu,%lu,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
           rows, size, offset, actual[0], actual[1], actual[2], actual[3]);
    ++rows;
}
static void guard_result(uint64_t actual, uint64_t expected) {
    require(actual == expected, "protected-page/no-read/tail result");
    printf("GUARD,%lu,%" PRIu64 "\n", guard_rows, actual);
    ++guard_rows;
}
static void observe_guard_pages(void) {
    long page_value = sysconf(_SC_PAGESIZE);
    require(page_value >= 4096 && page_value <= 65536, "bounded page size");
    size_t page = (size_t)page_value;
    unsigned char *mapping = mmap(NULL, page * 3, PROT_NONE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    require(mapping != MAP_FAILED, "mmap guards");
    unsigned char *never_read = mapping;
    guard_result(_find_first_bit(never_read, 0, 0), 0);
    guard_result(_find_first_zero_bit(never_read, 0, 0), 0);
    guard_result(_find_next_bit(never_read, 0, 64, 64), 64);
    guard_result(_find_next_zero_bit(never_read, 0, 64, 64), 64);
    guard_result(_find_next_bit(never_read, 0, 1, UINT64_MAX), 1);
    guard_result(_find_next_zero_bit(never_read, 0, 1, UINT64_MAX), 1);
    require(mprotect(mapping + page, page, PROT_READ | PROT_WRITE) == 0, "writable middle page");
    unsigned char *edge = mapping + page * 2 - 8;
    memset(edge, 0, 8);
    edge[7] = 128;
    require(mprotect(mapping + page, page, PROT_READ) == 0, "immutable middle page");
    guard_result(_find_first_bit(edge, 8, 64), 63);
    guard_result(_find_next_bit(edge, 8, 64, 63), 63);
    guard_result(_find_first_zero_bit(edge, 8, 64), 0);
    guard_result(_find_next_zero_bit(edge, 8, 64, 0), 0);
    guard_result(_find_first_bit(edge, 8, 63), 63);
    guard_result(_find_next_bit(edge, 8, 63, 62), 63);
    require(munmap(mapping, page * 3) == 0, "munmap guards");
}
int main(void) {
    uint64_t endian_word = 1;
    require(*(unsigned char *)&endian_word == 1, "little-endian native target");
    static const unsigned long sizes[] = {
        0, 1, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 129,
        191, 192, 193, 511, 512, 513
    };
    puts("FIND_BIT_NATIVE_V1");
    for (unsigned int si = 0; si < sizeof(sizes) / sizeof(sizes[0]); ++si) {
        unsigned long size = sizes[si], count = (size + 63) / 64;
        unsigned long offsets[] = {0, 1, 31, 32, 63, 64, size ? size - 1 : 0,
                                   size, size + 1, ULONG_MAX, 1UL << 63};
        for (unsigned int pattern = 0; pattern < 8; ++pattern) {
            unsigned long words[32] = {0};
            for (unsigned long i = 0; i < count; ++i) {
                if (pattern == 0) words[i] = 0;
                if (pattern == 1) words[i] = ULONG_MAX;
                if (pattern == 2) words[i] = 0xaaaaaaaaaaaaaaaaUL;
                if (pattern == 3) words[i] = 0x5555555555555555UL;
                if (pattern == 4) words[i] = 1UL;
                if (pattern == 5) words[i] = 1UL << 63;
                if (pattern == 6) words[i] = 1UL << ((i * 13 + 7) % 64);
                if (pattern == 7) words[i] = ~(1UL << ((i * 11 + 3) % 64));
            }
            for (unsigned int oi = 0; oi < sizeof(offsets) / sizeof(offsets[0]); ++oi)
                observe(words, size, offsets[oi]);
        }
    }
    for (unsigned long bit = 0; bit < 128; ++bit) {
        for (unsigned int complement = 0; complement < 2; ++complement) {
            unsigned long words[3] = {0};
            words[bit / 64] = 1UL << (bit % 64);
            if (complement)
                for (unsigned int i = 0; i < 3; ++i) words[i] = ~words[i];
            static const unsigned long offsets[] = {0, 63, 64, 127, 128};
            for (unsigned int oi = 0; oi < 5; ++oi)
                observe(words, 129, offsets[oi]);
        }
    }
    for (unsigned int test = 0; test < 1024; ++test) {
        unsigned long size = 1 + next_random() % 2048;
        unsigned long count = (size + 63) / 64, words[32] = {0};
        for (unsigned long i = 0; i < count; ++i) words[i] = next_random();
        unsigned long offset = 0;
        if (test % 4 == 1) offset = size - 1;
        if (test % 4 == 2) offset = next_random() % (size + 1);
        if (test % 4 == 3) offset = ULONG_MAX;
        observe(words, size, offset);
    }
    observe_guard_pages();
    require(rows == 4152 && guard_rows == 12, "complete native recipe");
    printf("DONE,%lu,%lu,%lu\n", rows, guard_rows, rows * 4 + guard_rows);
    return 0;
}
