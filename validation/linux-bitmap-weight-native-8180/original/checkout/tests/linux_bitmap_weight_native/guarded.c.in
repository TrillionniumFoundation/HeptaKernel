/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
_Static_assert(sizeof(unsigned long) == 8 && sizeof(unsigned int) == 4, "LP64 Linux bitmap reference");
_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "little-endian borrowed ABI");
#define BITS_PER_LONG 64
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#include "reference/linux/lib/hweight.c"
#define __bitmap_weight linux_reference___bitmap_weight
#define bitmap_weight linux_reference_bitmap_weight
#include "reference/selected-weight.h"
#undef bitmap_weight
#undef __bitmap_weight

extern uint32_t __bitmap_weight(const unsigned char *, uint64_t, uint32_t);
extern uint32_t bitmap_weight(const unsigned char *, uint64_t, uint32_t);
typedef uint32_t (*weight_function)(const unsigned char *, uint64_t, uint32_t);
static weight_function const functions[2] = {__bitmap_weight, bitmap_weight};
enum { BW_CASES = 1414, BW_MAX_BITS = 65537, BW_MAX_EXTENT = 8200, BW_MAX_WORDS = 1025 };

static void fail(const char *message)
{
    fprintf(stderr, "BITMAP_WEIGHT_FAILURE %s\n", message);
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

static uint32_t independent_bits(const unsigned char *p, uint32_t count)
{
    uint32_t total = 0;
    for (uint32_t bit = 0; bit < count; ++bit)
        total += (p[bit / 8] >> (bit % 8)) & 1u;
    return total;
}

static unsigned int reference_constant(const unsigned long *bitmap, unsigned int nbits)
{
    switch (nbits) {
    case 0: return linux_reference_bitmap_weight(bitmap, 0);
    case 1: return linux_reference_bitmap_weight(bitmap, 1);
    case 2: return linux_reference_bitmap_weight(bitmap, 2);
    case 3: return linux_reference_bitmap_weight(bitmap, 3);
    case 4: return linux_reference_bitmap_weight(bitmap, 4);
    case 5: return linux_reference_bitmap_weight(bitmap, 5);
    case 6: return linux_reference_bitmap_weight(bitmap, 6);
    case 7: return linux_reference_bitmap_weight(bitmap, 7);
    case 8: return linux_reference_bitmap_weight(bitmap, 8);
    case 9: return linux_reference_bitmap_weight(bitmap, 9);
    case 10: return linux_reference_bitmap_weight(bitmap, 10);
    case 11: return linux_reference_bitmap_weight(bitmap, 11);
    case 12: return linux_reference_bitmap_weight(bitmap, 12);
    case 13: return linux_reference_bitmap_weight(bitmap, 13);
    case 14: return linux_reference_bitmap_weight(bitmap, 14);
    case 15: return linux_reference_bitmap_weight(bitmap, 15);
    case 16: return linux_reference_bitmap_weight(bitmap, 16);
    case 17: return linux_reference_bitmap_weight(bitmap, 17);
    case 18: return linux_reference_bitmap_weight(bitmap, 18);
    case 19: return linux_reference_bitmap_weight(bitmap, 19);
    case 20: return linux_reference_bitmap_weight(bitmap, 20);
    case 21: return linux_reference_bitmap_weight(bitmap, 21);
    case 22: return linux_reference_bitmap_weight(bitmap, 22);
    case 23: return linux_reference_bitmap_weight(bitmap, 23);
    case 24: return linux_reference_bitmap_weight(bitmap, 24);
    case 25: return linux_reference_bitmap_weight(bitmap, 25);
    case 26: return linux_reference_bitmap_weight(bitmap, 26);
    case 27: return linux_reference_bitmap_weight(bitmap, 27);
    case 28: return linux_reference_bitmap_weight(bitmap, 28);
    case 29: return linux_reference_bitmap_weight(bitmap, 29);
    case 30: return linux_reference_bitmap_weight(bitmap, 30);
    case 31: return linux_reference_bitmap_weight(bitmap, 31);
    case 32: return linux_reference_bitmap_weight(bitmap, 32);
    case 33: return linux_reference_bitmap_weight(bitmap, 33);
    case 34: return linux_reference_bitmap_weight(bitmap, 34);
    case 35: return linux_reference_bitmap_weight(bitmap, 35);
    case 36: return linux_reference_bitmap_weight(bitmap, 36);
    case 37: return linux_reference_bitmap_weight(bitmap, 37);
    case 38: return linux_reference_bitmap_weight(bitmap, 38);
    case 39: return linux_reference_bitmap_weight(bitmap, 39);
    case 40: return linux_reference_bitmap_weight(bitmap, 40);
    case 41: return linux_reference_bitmap_weight(bitmap, 41);
    case 42: return linux_reference_bitmap_weight(bitmap, 42);
    case 43: return linux_reference_bitmap_weight(bitmap, 43);
    case 44: return linux_reference_bitmap_weight(bitmap, 44);
    case 45: return linux_reference_bitmap_weight(bitmap, 45);
    case 46: return linux_reference_bitmap_weight(bitmap, 46);
    case 47: return linux_reference_bitmap_weight(bitmap, 47);
    case 48: return linux_reference_bitmap_weight(bitmap, 48);
    case 49: return linux_reference_bitmap_weight(bitmap, 49);
    case 50: return linux_reference_bitmap_weight(bitmap, 50);
    case 51: return linux_reference_bitmap_weight(bitmap, 51);
    case 52: return linux_reference_bitmap_weight(bitmap, 52);
    case 53: return linux_reference_bitmap_weight(bitmap, 53);
    case 54: return linux_reference_bitmap_weight(bitmap, 54);
    case 55: return linux_reference_bitmap_weight(bitmap, 55);
    case 56: return linux_reference_bitmap_weight(bitmap, 56);
    case 57: return linux_reference_bitmap_weight(bitmap, 57);
    case 58: return linux_reference_bitmap_weight(bitmap, 58);
    case 59: return linux_reference_bitmap_weight(bitmap, 59);
    case 60: return linux_reference_bitmap_weight(bitmap, 60);
    case 61: return linux_reference_bitmap_weight(bitmap, 61);
    case 62: return linux_reference_bitmap_weight(bitmap, 62);
    case 63: return linux_reference_bitmap_weight(bitmap, 63);
    case 64: return linux_reference_bitmap_weight(bitmap, 64);
    default: return linux_reference_bitmap_weight(bitmap, nbits);
    }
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
    if (memcmp(header, "BWGT01\0\0", 8) != 0 ||
        read_u32(header + 8) != BW_CASES || read_u32(header + 12) != BW_MAX_EXTENT)
        fail("fixture header");
    long page_long = sysconf(_SC_PAGESIZE);
    if (page_long <= 0 || ((unsigned long)page_long % 8) != 0)
        fail("page geometry");
    size_t page = (size_t)page_long;
    size_t capacity = ((BW_MAX_EXTENT + 16 + page - 1) / page) * page;
    size_t map_size = capacity + 2 * page;
    unsigned char *mapping = mmap(NULL, map_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED)
        fail("guard mapping");
    unsigned char *accessible = mapping + page;
    unsigned char *snapshot = malloc(capacity);
    if (snapshot == NULL)
        fail("snapshot");
    unsigned long reference_words[BW_MAX_WORDS];
    unsigned char data[BW_MAX_EXTENT];
    printf("BITMAP_WEIGHT_GUARDED_V1\n");
    for (uint32_t index = 0; index < BW_CASES; ++index) {
        unsigned char record[16];
        read_exact(fixture, record, sizeof(record));
        uint32_t row = read_u32(record);
        uint32_t nbits = read_u32(record + 4);
        uint32_t extent = read_u32(record + 8);
        uint32_t expected = read_u32(record + 12);
        uint64_t needed = 8 * (((uint64_t)nbits + 63) / 64);
        if (row != index || nbits > BW_MAX_BITS || extent != needed ||
            extent > BW_MAX_EXTENT || expected > nbits)
            fail("fixture row");
        read_exact(fixture, data, extent);
        if (independent_bits(data, nbits) != expected)
            fail("independent bit oracle");
        memset(reference_words, 0, sizeof(reference_words));
        memcpy(reference_words, data, extent);
        volatile unsigned int dynamic_nbits = nbits;
        if (linux_reference___bitmap_weight(reference_words, nbits) != expected ||
            linux_reference_bitmap_weight(reference_words, dynamic_nbits) != expected ||
            reference_constant(reference_words, nbits) != expected)
            fail("original Linux generic/public/constant reference");
        uint64_t hash = bytes_hash(data, extent);
        for (unsigned placement = 0; placement < 3; ++placement) {
            if (mprotect(accessible, capacity, PROT_READ | PROT_WRITE) != 0)
                fail("writable fixture placement");
            memset(accessible, 0xa5, capacity);
            unsigned char *bitmap = placement == 0 ? accessible :
                placement == 1 ? accessible + capacity - extent : accessible + 1;
            if (extent != 0)
                memcpy(bitmap, data, extent);
            memcpy(snapshot, accessible, capacity);
            if (mprotect(accessible, capacity, PROT_READ) != 0)
                fail("immutable fixture placement");
            for (unsigned which = 0; which < 2; ++which) {
                uint32_t actual = functions[which](bitmap, extent, nbits);
                if (actual != expected || memcmp(snapshot, accessible, capacity) != 0)
                    fail("HIA result or read-only memory");
                printf("ROW,%" PRIu32 ",%u,%u,%" PRIu32 ",%" PRIu32 ",%" PRIu32
                       ",%" PRIu32 ",%016" PRIx64 "\n",
                       index, placement, which, nbits, extent, expected, actual, hash);
            }
        }
    }
    if (fgetc(fixture) != EOF || ferror(fixture) || fclose(fixture) != 0)
        fail("complete fixture EOF");
    const unsigned char *zeros[2] = {NULL, mapping};
    for (unsigned pointer = 0; pointer < 2; ++pointer) {
        for (unsigned which = 0; which < 2; ++which) {
            uint32_t actual = functions[which](zeros[pointer], 0, 0);
            if (actual != 0 || memcmp(snapshot, accessible, capacity) != 0)
                fail("inaccessible zero-size view");
            printf("ZERO,%u,%u,0\n", pointer, which);
        }
    }
    if (linux_reference___bitmap_weight(NULL, 0) != 0 ||
        linux_reference_bitmap_weight(NULL, 0) != 0 || reference_constant(NULL, 0) != 0)
        fail("original zero-size reference");
    printf("DONE,1414,3,2,4,8488\n");
    free(snapshot);
    if (munmap(mapping, map_size) != 0 || fflush(stdout) != 0)
        fail("final release");
    return 0;
}
