/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
_Static_assert(sizeof(unsigned long) == 8 && sizeof(unsigned int) == 4, "LP64 Linux bitmap reference");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "little-endian borrowed ABI");
#define BITS_PER_LONG 64
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#include "reference/linux/lib/hweight.c"
#define __bitmap_weight_and linux_reference___bitmap_weight_and
#define __bitmap_weight_andnot linux_reference___bitmap_weight_andnot
#define bitmap_weight_and linux_reference_bitmap_weight_and
#define bitmap_weight_andnot linux_reference_bitmap_weight_andnot
#include "reference/selected-weight-pair.h"
#undef bitmap_weight_andnot
#undef bitmap_weight_and
#undef __bitmap_weight_andnot
#undef __bitmap_weight_and
_Static_assert(sizeof(linux_reference___bitmap_weight_and(NULL, NULL, 0)) == 4, "generic u32");
_Static_assert(sizeof(linux_reference_bitmap_weight_and(NULL, NULL, 0)) == 8, "public LP64 u64");
_Static_assert(sizeof(linux_reference___bitmap_weight_andnot(NULL, NULL, 0)) == 4, "generic andnot u32");
_Static_assert(sizeof(linux_reference_bitmap_weight_andnot(NULL, NULL, 0)) == 8, "public andnot LP64 u64");
extern uint32_t __bitmap_weight_and(const unsigned char *, uint64_t, const unsigned char *, uint64_t, uint32_t);
extern uint32_t __bitmap_weight_andnot(const unsigned char *, uint64_t, const unsigned char *, uint64_t, uint32_t);
extern uint64_t bitmap_weight_and(const unsigned char *, uint64_t, const unsigned char *, uint64_t, uint32_t);
extern uint64_t bitmap_weight_andnot(const unsigned char *, uint64_t, const unsigned char *, uint64_t, uint32_t);
enum { BP_CASES = 1680, BP_MAX_BITS = 65537, BP_MAX_EXTENT = 8200, BP_MAX_WORDS = 1025 };

static void fail(const char *message)
{
    fprintf(stderr, "BITMAP_WEIGHT_PAIR_FAILURE %s\n", message);
    exit(1);
}
static void read_exact(FILE *stream, unsigned char *out, size_t count)
{
    if (fread(out, 1, count, stream) != count)
        fail("incomplete fixed fixture");
}
static uint32_t read_u32(const unsigned char *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t bytes_hash(const unsigned char *p, size_t count)
{
    uint64_t value = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i)
        value = (value ^ p[i]) * UINT64_C(1099511628211);
    return value;
}
static uint64_t call_export(unsigned which, const unsigned char *left, uint64_t left_size,
                            const unsigned char *right, uint64_t right_size, uint32_t nbits)
{
    switch (which) {
    case 0: return __bitmap_weight_and(left, left_size, right, right_size, nbits);
    case 1: return __bitmap_weight_andnot(left, left_size, right, right_size, nbits);
    case 2: return bitmap_weight_and(left, left_size, right, right_size, nbits);
    case 3: return bitmap_weight_andnot(left, left_size, right, right_size, nbits);
    default: fail("four exact exports");
    }
    return UINT64_MAX;
}
static unsigned long reference_constant(const unsigned long *left, const unsigned long *right,
                                         unsigned int nbits, unsigned operation)
{
    if (operation == 0) {
        switch (nbits) {
        case 0: return linux_reference_bitmap_weight_and(left, right, 0);
        case 1: return linux_reference_bitmap_weight_and(left, right, 1);
        case 2: return linux_reference_bitmap_weight_and(left, right, 2);
        case 3: return linux_reference_bitmap_weight_and(left, right, 3);
        case 4: return linux_reference_bitmap_weight_and(left, right, 4);
        case 5: return linux_reference_bitmap_weight_and(left, right, 5);
        case 6: return linux_reference_bitmap_weight_and(left, right, 6);
        case 7: return linux_reference_bitmap_weight_and(left, right, 7);
        case 8: return linux_reference_bitmap_weight_and(left, right, 8);
        case 9: return linux_reference_bitmap_weight_and(left, right, 9);
        case 10: return linux_reference_bitmap_weight_and(left, right, 10);
        case 11: return linux_reference_bitmap_weight_and(left, right, 11);
        case 12: return linux_reference_bitmap_weight_and(left, right, 12);
        case 13: return linux_reference_bitmap_weight_and(left, right, 13);
        case 14: return linux_reference_bitmap_weight_and(left, right, 14);
        case 15: return linux_reference_bitmap_weight_and(left, right, 15);
        case 16: return linux_reference_bitmap_weight_and(left, right, 16);
        case 17: return linux_reference_bitmap_weight_and(left, right, 17);
        case 18: return linux_reference_bitmap_weight_and(left, right, 18);
        case 19: return linux_reference_bitmap_weight_and(left, right, 19);
        case 20: return linux_reference_bitmap_weight_and(left, right, 20);
        case 21: return linux_reference_bitmap_weight_and(left, right, 21);
        case 22: return linux_reference_bitmap_weight_and(left, right, 22);
        case 23: return linux_reference_bitmap_weight_and(left, right, 23);
        case 24: return linux_reference_bitmap_weight_and(left, right, 24);
        case 25: return linux_reference_bitmap_weight_and(left, right, 25);
        case 26: return linux_reference_bitmap_weight_and(left, right, 26);
        case 27: return linux_reference_bitmap_weight_and(left, right, 27);
        case 28: return linux_reference_bitmap_weight_and(left, right, 28);
        case 29: return linux_reference_bitmap_weight_and(left, right, 29);
        case 30: return linux_reference_bitmap_weight_and(left, right, 30);
        case 31: return linux_reference_bitmap_weight_and(left, right, 31);
        case 32: return linux_reference_bitmap_weight_and(left, right, 32);
        case 33: return linux_reference_bitmap_weight_and(left, right, 33);
        case 34: return linux_reference_bitmap_weight_and(left, right, 34);
        case 35: return linux_reference_bitmap_weight_and(left, right, 35);
        case 36: return linux_reference_bitmap_weight_and(left, right, 36);
        case 37: return linux_reference_bitmap_weight_and(left, right, 37);
        case 38: return linux_reference_bitmap_weight_and(left, right, 38);
        case 39: return linux_reference_bitmap_weight_and(left, right, 39);
        case 40: return linux_reference_bitmap_weight_and(left, right, 40);
        case 41: return linux_reference_bitmap_weight_and(left, right, 41);
        case 42: return linux_reference_bitmap_weight_and(left, right, 42);
        case 43: return linux_reference_bitmap_weight_and(left, right, 43);
        case 44: return linux_reference_bitmap_weight_and(left, right, 44);
        case 45: return linux_reference_bitmap_weight_and(left, right, 45);
        case 46: return linux_reference_bitmap_weight_and(left, right, 46);
        case 47: return linux_reference_bitmap_weight_and(left, right, 47);
        case 48: return linux_reference_bitmap_weight_and(left, right, 48);
        case 49: return linux_reference_bitmap_weight_and(left, right, 49);
        case 50: return linux_reference_bitmap_weight_and(left, right, 50);
        case 51: return linux_reference_bitmap_weight_and(left, right, 51);
        case 52: return linux_reference_bitmap_weight_and(left, right, 52);
        case 53: return linux_reference_bitmap_weight_and(left, right, 53);
        case 54: return linux_reference_bitmap_weight_and(left, right, 54);
        case 55: return linux_reference_bitmap_weight_and(left, right, 55);
        case 56: return linux_reference_bitmap_weight_and(left, right, 56);
        case 57: return linux_reference_bitmap_weight_and(left, right, 57);
        case 58: return linux_reference_bitmap_weight_and(left, right, 58);
        case 59: return linux_reference_bitmap_weight_and(left, right, 59);
        case 60: return linux_reference_bitmap_weight_and(left, right, 60);
        case 61: return linux_reference_bitmap_weight_and(left, right, 61);
        case 62: return linux_reference_bitmap_weight_and(left, right, 62);
        case 63: return linux_reference_bitmap_weight_and(left, right, 63);
        case 64: return linux_reference_bitmap_weight_and(left, right, 64);
        default: return linux_reference_bitmap_weight_and(left, right, nbits);
        }
    }
    switch (nbits) {
    case 0: return linux_reference_bitmap_weight_andnot(left, right, 0);
    case 1: return linux_reference_bitmap_weight_andnot(left, right, 1);
    case 2: return linux_reference_bitmap_weight_andnot(left, right, 2);
    case 3: return linux_reference_bitmap_weight_andnot(left, right, 3);
    case 4: return linux_reference_bitmap_weight_andnot(left, right, 4);
    case 5: return linux_reference_bitmap_weight_andnot(left, right, 5);
    case 6: return linux_reference_bitmap_weight_andnot(left, right, 6);
    case 7: return linux_reference_bitmap_weight_andnot(left, right, 7);
    case 8: return linux_reference_bitmap_weight_andnot(left, right, 8);
    case 9: return linux_reference_bitmap_weight_andnot(left, right, 9);
    case 10: return linux_reference_bitmap_weight_andnot(left, right, 10);
    case 11: return linux_reference_bitmap_weight_andnot(left, right, 11);
    case 12: return linux_reference_bitmap_weight_andnot(left, right, 12);
    case 13: return linux_reference_bitmap_weight_andnot(left, right, 13);
    case 14: return linux_reference_bitmap_weight_andnot(left, right, 14);
    case 15: return linux_reference_bitmap_weight_andnot(left, right, 15);
    case 16: return linux_reference_bitmap_weight_andnot(left, right, 16);
    case 17: return linux_reference_bitmap_weight_andnot(left, right, 17);
    case 18: return linux_reference_bitmap_weight_andnot(left, right, 18);
    case 19: return linux_reference_bitmap_weight_andnot(left, right, 19);
    case 20: return linux_reference_bitmap_weight_andnot(left, right, 20);
    case 21: return linux_reference_bitmap_weight_andnot(left, right, 21);
    case 22: return linux_reference_bitmap_weight_andnot(left, right, 22);
    case 23: return linux_reference_bitmap_weight_andnot(left, right, 23);
    case 24: return linux_reference_bitmap_weight_andnot(left, right, 24);
    case 25: return linux_reference_bitmap_weight_andnot(left, right, 25);
    case 26: return linux_reference_bitmap_weight_andnot(left, right, 26);
    case 27: return linux_reference_bitmap_weight_andnot(left, right, 27);
    case 28: return linux_reference_bitmap_weight_andnot(left, right, 28);
    case 29: return linux_reference_bitmap_weight_andnot(left, right, 29);
    case 30: return linux_reference_bitmap_weight_andnot(left, right, 30);
    case 31: return linux_reference_bitmap_weight_andnot(left, right, 31);
    case 32: return linux_reference_bitmap_weight_andnot(left, right, 32);
    case 33: return linux_reference_bitmap_weight_andnot(left, right, 33);
    case 34: return linux_reference_bitmap_weight_andnot(left, right, 34);
    case 35: return linux_reference_bitmap_weight_andnot(left, right, 35);
    case 36: return linux_reference_bitmap_weight_andnot(left, right, 36);
    case 37: return linux_reference_bitmap_weight_andnot(left, right, 37);
    case 38: return linux_reference_bitmap_weight_andnot(left, right, 38);
    case 39: return linux_reference_bitmap_weight_andnot(left, right, 39);
    case 40: return linux_reference_bitmap_weight_andnot(left, right, 40);
    case 41: return linux_reference_bitmap_weight_andnot(left, right, 41);
    case 42: return linux_reference_bitmap_weight_andnot(left, right, 42);
    case 43: return linux_reference_bitmap_weight_andnot(left, right, 43);
    case 44: return linux_reference_bitmap_weight_andnot(left, right, 44);
    case 45: return linux_reference_bitmap_weight_andnot(left, right, 45);
    case 46: return linux_reference_bitmap_weight_andnot(left, right, 46);
    case 47: return linux_reference_bitmap_weight_andnot(left, right, 47);
    case 48: return linux_reference_bitmap_weight_andnot(left, right, 48);
    case 49: return linux_reference_bitmap_weight_andnot(left, right, 49);
    case 50: return linux_reference_bitmap_weight_andnot(left, right, 50);
    case 51: return linux_reference_bitmap_weight_andnot(left, right, 51);
    case 52: return linux_reference_bitmap_weight_andnot(left, right, 52);
    case 53: return linux_reference_bitmap_weight_andnot(left, right, 53);
    case 54: return linux_reference_bitmap_weight_andnot(left, right, 54);
    case 55: return linux_reference_bitmap_weight_andnot(left, right, 55);
    case 56: return linux_reference_bitmap_weight_andnot(left, right, 56);
    case 57: return linux_reference_bitmap_weight_andnot(left, right, 57);
    case 58: return linux_reference_bitmap_weight_andnot(left, right, 58);
    case 59: return linux_reference_bitmap_weight_andnot(left, right, 59);
    case 60: return linux_reference_bitmap_weight_andnot(left, right, 60);
    case 61: return linux_reference_bitmap_weight_andnot(left, right, 61);
    case 62: return linux_reference_bitmap_weight_andnot(left, right, 62);
    case 63: return linux_reference_bitmap_weight_andnot(left, right, 63);
    case 64: return linux_reference_bitmap_weight_andnot(left, right, 64);
    default: return linux_reference_bitmap_weight_andnot(left, right, nbits);
    }
}
struct guarded {
    unsigned char *mapping;
    unsigned char *data;
    unsigned char *snapshot;
    size_t capacity;
    size_t total;
};
static struct guarded make_guarded(size_t page)
{
    struct guarded g;
    g.capacity = ((BP_MAX_EXTENT + 32 + page - 1) / page) * page;
    g.total = g.capacity + 2 * page;
    g.mapping = mmap(NULL, g.total, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g.mapping == MAP_FAILED)
        fail("guard mapping");
    g.data = g.mapping + page;
    g.snapshot = malloc(g.capacity);
    if (g.snapshot == NULL)
        fail("whole mapping snapshot");
    return g;
}
static void writable(struct guarded *g)
{
    if (mprotect(g->data, g->capacity, PROT_READ | PROT_WRITE) != 0)
        fail("writable placement");
    memset(g->data, 0xa5, g->capacity);
}
static void readonly(struct guarded *g)
{
    memcpy(g->snapshot, g->data, g->capacity);
    if (mprotect(g->data, g->capacity, PROT_READ) != 0)
        fail("read-only placement");
}
static unsigned char *placement(struct guarded *g, size_t span, unsigned where, size_t misalignment)
{
    if (span + misalignment > g->capacity)
        fail("bounded mapping extent");
    if (where == 0)
        return g->data;
    if (where == 1)
        return g->data + g->capacity - span;
    return g->data + misalignment;
}
static void unchanged(struct guarded *g)
{
    if (memcmp(g->snapshot, g->data, g->capacity) != 0)
        fail("all accessible bytes unchanged");
}
static void expect_short_trap(unsigned row, uint32_t nbits, unsigned side, unsigned which,
                              unsigned kind, const unsigned char *left, uint64_t left_size,
                              const unsigned char *right, uint64_t right_size)
{
    if (fflush(stdout) != 0)
        fail("pre-fork output flush");
    pid_t child = fork();
    if (child < 0)
        fail("bounded trap-control fork");
    if (child == 0) {
        (void)call_export(which, left, left_size, right, right_size, nbits);
        _exit(97);
    }
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != child || !WIFSIGNALED(status) || WTERMSIG(status) != SIGILL)
        fail("short view must take checked HIA UD2, not return or SIGSEGV");
    printf("SHORT,%u,%" PRIu32 ",%u,%u,%u,SIGILL\n", row, nbits, side, which, kind);
}
int main(int argc, char **argv)
{
    if (argc != 2)
        fail("one fixed fixture path");
    FILE *fixture = fopen(argv[1], "rb");
    if (fixture == NULL)
        fail("fixture open");
    unsigned char header[16];
    read_exact(fixture, header, sizeof(header));
    if (memcmp(header, "BWPAIR01", 8) != 0 ||
        read_u32(header + 8) != BP_CASES || read_u32(header + 12) != BP_MAX_EXTENT)
        fail("fixed fixture header");
    long page_long = sysconf(_SC_PAGESIZE);
    if (page_long <= 0 || ((unsigned long)page_long % 8) != 0)
        fail("page geometry");
    size_t page = (size_t)page_long;
    struct guarded a = make_guarded(page);
    struct guarded b = make_guarded(page);
    unsigned char left_data[BP_MAX_EXTENT], right_data[BP_MAX_EXTENT];
    unsigned long left_words[BP_MAX_WORDS], right_words[BP_MAX_WORDS];
    uint64_t returned = 0;
    printf("BITMAP_WEIGHT_PAIR_GUARDED_V1\n");
    for (uint32_t index = 0; index < BP_CASES; ++index) {
        unsigned char record[32];
        read_exact(fixture, record, sizeof(record));
        uint32_t row = read_u32(record);
        uint32_t nbits = read_u32(record + 4);
        uint32_t extent = read_u32(record + 8);
        uint32_t mode = read_u32(record + 12);
        uint32_t extra_left = read_u32(record + 16);
        uint32_t extra_right = read_u32(record + 20);
        uint32_t expected[2] = {read_u32(record + 24), read_u32(record + 28)};
        uint64_t needed = 8 * (((uint64_t)nbits + 63) / 64);
        uint32_t expected_mode = index % 12 == 10 ? 1 : index % 12 == 11 ? 2 : 0;
        const uint32_t left_extras[3] = {0, 1, 7};
        const uint32_t right_extras[4] = {0, 3, 0, 11};
        if (row != index || nbits > BP_MAX_BITS || extent != needed || extent > BP_MAX_EXTENT ||
            mode != expected_mode || extra_left != left_extras[index % 3] ||
            extra_right != right_extras[index % 4] || expected[0] > nbits || expected[1] > nbits)
            fail("fixed row fields and independent extents");
        read_exact(fixture, left_data, extent);
        read_exact(fixture, right_data, extent);
        uint32_t bit_counts[2] = {0, 0};
        for (uint32_t bit = 0; bit < nbits; ++bit) {
            unsigned l = (left_data[bit / 8] >> (bit % 8)) & 1u;
            unsigned r = (right_data[bit / 8] >> (bit % 8)) & 1u;
            bit_counts[0] += l && r;
            bit_counts[1] += l && !r;
        }
        if (bit_counts[0] != expected[0] || bit_counts[1] != expected[1])
            fail("independent valid-bit count");
        if ((mode == 1 && memcmp(left_data, right_data, extent) != 0) ||
            (mode == 2 && extent != 0 && memcmp(left_data + 1, right_data, extent - 1) != 0))
            fail("fixed alias byte compatibility");
        memset(left_words, 0, sizeof(left_words));
        memset(right_words, 0, sizeof(right_words));
        memcpy(left_words, left_data, extent);
        memcpy(right_words, right_data, extent);
        volatile unsigned int dynamic_bits = nbits;
        if (linux_reference___bitmap_weight_and(left_words, right_words, nbits) != expected[0] ||
            linux_reference___bitmap_weight_andnot(left_words, right_words, nbits) != expected[1] ||
            linux_reference_bitmap_weight_and(left_words, right_words, dynamic_bits) != expected[0] ||
            linux_reference_bitmap_weight_andnot(left_words, right_words, dynamic_bits) != expected[1] ||
            reference_constant(left_words, right_words, nbits, 0) != expected[0] ||
            reference_constant(left_words, right_words, nbits, 1) != expected[1])
            fail("original generic/public/dynamic/constant Linux references");
        uint64_t hashes[2] = {bytes_hash(left_data, extent), bytes_hash(right_data, extent)};
        uint64_t left_size = extent + extra_left, right_size = extent + extra_right;
        for (unsigned where = 0; where < 3; ++where) {
            writable(&a);
            unsigned char *left;
            unsigned char *right;
            if (mode == 0) {
                writable(&b);
                left = placement(&a, (size_t)left_size, where, 1);
                right = placement(&b, (size_t)right_size, where == 2 ? 2 : 1 - where, 3);
            } else {
                size_t delta = mode == 2 ? 1 : 0;
                size_t span = (size_t)left_size > delta + (size_t)right_size ?
                              (size_t)left_size : delta + (size_t)right_size;
                left = placement(&a, span, where, 1);
                right = left + delta;
            }
            memcpy(left, left_data, extent);
            memcpy(right, right_data, extent);
            if (memcmp(left, left_data, extent) != 0 || memcmp(right, right_data, extent) != 0)
                fail("exact placed payloads");
            readonly(&a);
            if (mode == 0)
                readonly(&b);
            uint64_t values[4];
            for (unsigned which = 0; which < 4; ++which) {
                values[which] = call_export(which, left, left_size, right, right_size, nbits);
                ++returned;
                if (values[which] != expected[which % 2])
                    fail("HIA unsigned generic/public result");
                unchanged(&a);
                if (mode == 0)
                    unchanged(&b);
            }
            printf("ROW,%" PRIu32 ",%u,%" PRIu32 ",%" PRIu32 ",%" PRIu64 ",%" PRIu64
                   ",%" PRIu32 ",%" PRIu32 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64
                   ",%016" PRIx64 ",%016" PRIx64 "\n",
                   index, where, mode, nbits, left_size, right_size, expected[0], expected[1],
                   values[0], values[1], values[2], values[3], hashes[0], hashes[1]);
        }
    }
    if (fgetc(fixture) != EOF || ferror(fixture) || fclose(fixture) != 0)
        fail("complete fixture EOF");
    for (unsigned combination = 0; combination < 4; ++combination) {
        const unsigned char *left = combination & 2 ? a.mapping : NULL;
        const unsigned char *right = combination & 1 ? b.mapping : NULL;
        uint64_t values[4];
        for (unsigned which = 0; which < 4; ++which) {
            values[which] = call_export(which, left, 0, right, 0, 0);
            ++returned;
            if (values[which] != 0)
                fail("zero length no-read on both pointers");
        }
        printf("ZERO,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
               combination, values[0], values[1], values[2], values[3]);
    }
    if (linux_reference___bitmap_weight_and(NULL, NULL, 0) != 0 ||
        linux_reference___bitmap_weight_andnot(NULL, NULL, 0) != 0 ||
        reference_constant(NULL, NULL, 0, 0) != 0 || reference_constant(NULL, NULL, 0, 1) != 0)
        fail("original zero-length references");
    writable(&a);
    memset(a.data, 0xff, 16);
    readonly(&a);
    unsigned short_count = 0;
    const uint32_t short_bits[3] = {1, 64, 65};
    for (unsigned n = 0; n < 3; ++n) {
        uint32_t nbits = short_bits[n];
        uint64_t extent = 8 * (((uint64_t)nbits + 63) / 64);
        for (unsigned side = 0; side < 2; ++side) {
            for (unsigned which = 0; which < 4; ++which) {
                expect_short_trap(short_count++, nbits, side, which, 0, a.data,
                                  side == 0 ? extent - 1 : extent, a.data,
                                  side == 1 ? extent - 1 : extent);
                unchanged(&a);
            }
        }
    }
    for (unsigned side = 0; side < 2; ++side) {
        for (unsigned which = 0; which < 4; ++which) {
            expect_short_trap(short_count++, 1, side, which, 1,
                              side == 0 ? a.mapping : a.data, side == 0 ? 0 : 8,
                              side == 1 ? a.mapping : a.data, side == 1 ? 0 : 8);
            unchanged(&a);
        }
    }
    if (returned != UINT64_C(20176) || short_count != 32)
        fail("all returned and trapped entries counted separately");
    printf("DONE,1680,3,4,16,32,%" PRIu64 ",%" PRIu64 "\n",
           returned, returned + short_count);
    free(a.snapshot);
    free(b.snapshot);
    if (munmap(a.mapping, a.total) != 0 || munmap(b.mapping, b.total) != 0 || fflush(stdout) != 0)
        fail("final release");
    return 0;
}
