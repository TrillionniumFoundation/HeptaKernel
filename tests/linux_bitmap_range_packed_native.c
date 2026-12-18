/* SPDX-License-Identifier: GPL-2.0-only */
/* Independent bit-at-a-time oracle for checked packed bitmap updates. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern uint32_t native_linux_bitmap_set_packed(unsigned char *, size_t, uint32_t, uint32_t);
extern uint32_t native_linux_bitmap_clear_packed(unsigned char *, size_t, uint32_t, uint32_t);
static uint64_t attempts, successes, short_views, invalid_ranges, checked_bytes;
static const uint32_t values[] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,
    31,32,33,63,64,65,127,128,129,255,256,257,4095,4096,4097,65535,65536,65537};

static void fail(const char *reason, uint32_t start, uint32_t count, unsigned op)
{
    fprintf(stderr, "%s start=%u count=%u op=%u\n", reason, start, count, op);
    exit(1);
}

static uint32_t invoke(unsigned op, unsigned char *destination, size_t available, uint32_t start, uint32_t count)
{
    ++attempts;
    return op ? native_linux_bitmap_set_packed(destination, available, start, count)
              : native_linux_bitmap_clear_packed(destination, available, start, count);
}

static void record(uint32_t status)
{
    if (status == 0) ++successes;
    else if (status == 1) ++invalid_ranges;
    else if (status == 2) ++short_views;
    else exit(2);
}

static void ordinary_case(uint32_t start, uint32_t count, unsigned op, unsigned placement, unsigned shape, size_t page)
{
    size_t required = count ? (size_t)(((uint64_t)start + count + 7u) / 8u) : 0;
    if (shape == 2 && required == 0) return;
    size_t available = shape == 0 ? required : shape == 1 ? required + 13u : required - 1u;
    size_t capacity = ((required + 32u + page - 1u) / page) * page;
    size_t mapping_size = capacity + 2u * page;
    unsigned char *mapping = mmap(NULL, mapping_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) fail("mmap", start, count, op);
    unsigned char *body = mapping + page;
    if (mprotect(body, capacity, PROT_READ | PROT_WRITE) != 0) fail("mprotect", start, count, op);
    unsigned char *expected = malloc(capacity);
    if (expected == NULL) fail("malloc", start, count, op);
    for (size_t i = 0; i < capacity; ++i)
        body[i] = (unsigned char)(17u + 37u * i + 11u * start + 19u * count + 53u * op + 7u * shape);
    memcpy(expected, body, capacity);
    size_t offset = placement == 0 ? 0 : placement == 1 ? capacity - available : 1u;
    uint32_t expected_status = shape == 2 ? 2u : 0u;
    if (expected_status == 0) {
        for (uint32_t i = 0; i < count; ++i) {
            uint64_t bit = (uint64_t)start + i;
            unsigned char mask = (unsigned char)(1u << (bit % 8u));
            if (op) expected[offset + bit / 8u] |= mask;
            else expected[offset + bit / 8u] &= (unsigned char)~mask;
        }
    }
    uint32_t status = invoke(op, body + offset, available, start, count);
    if (status != expected_status) fail("status", start, count, op);
    if (memcmp(body, expected, capacity) != 0) fail("whole-buffer bits", start, count, op);
    checked_bytes += capacity;
    record(status);
    free(expected);
    if (munmap(mapping, mapping_size) != 0) fail("munmap", start, count, op);
}

static void no_write_case(uint32_t start, uint32_t count, uint32_t expected_status)
{
    for (unsigned op = 0; op != 2; ++op) {
        unsigned char actual[64], expected[64];
        for (size_t i = 0; i != sizeof(actual); ++i) actual[i] = (unsigned char)(i * 29u + 91u);
        memcpy(expected, actual, sizeof(actual));
        uint32_t status = invoke(op, actual, sizeof(actual), start, count);
        if (status != expected_status || memcmp(actual, expected, sizeof(actual)) != 0)
            fail("range-boundary no-write", start, count, op);
        checked_bytes += sizeof(actual);
        record(status);
    }
}

int main(void)
{
    long page_value = sysconf(_SC_PAGESIZE);
    if (page_value <= 0 || (unsigned long)page_value > 1048576u) return 2;
    size_t page = (size_t)page_value;
    size_t nvalues = sizeof(values) / sizeof(values[0]);
    for (size_t s = 0; s != nvalues; ++s)
        for (size_t n = 0; n != nvalues; ++n)
            for (unsigned op = 0; op != 2; ++op)
                for (unsigned placement = 0; placement != 3; ++placement)
                    for (unsigned shape = 0; shape != 3; ++shape)
                        ordinary_case(values[s], values[n], op, placement, shape, page);
    for (uint32_t delta = 0; delta != 64; ++delta) {
        no_write_case(UINT32_MAX - delta, delta + 1u, 1);
        no_write_case(UINT32_MAX - delta, delta, delta ? 2 : 0);
    }
    no_write_case(0, UINT32_C(2147483647), 2);
    no_write_case(UINT32_C(2147483648), UINT32_C(2147483647), 2);
    no_write_case(UINT32_C(2147483649), UINT32_C(2147483647), 1);
    const uint32_t signed_starts[] = {0,16,UINT32_MAX};
    for (size_t i = 0; i != sizeof(signed_starts) / sizeof(signed_starts[0]); ++i) {
        no_write_case(signed_starts[i], UINT32_C(2147483648), 1);
        no_write_case(signed_starts[i], UINT32_MAX, 1);
    }
    unsigned char *inaccessible = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (inaccessible == MAP_FAILED) return 2;
    const uint32_t zero_starts[] = {0,1,7,8,63,64,UINT32_MAX};
    for (unsigned op = 0; op != 2; ++op) {
        for (size_t i = 0; i != sizeof(zero_starts) / sizeof(zero_starts[0]); ++i) {
            if (invoke(op, NULL, 0, zero_starts[i], 0) != 0 || invoke(op, inaccessible, 0, zero_starts[i], 0) != 0)
                fail("zero-length no access", zero_starts[i], 0, op);
            successes += 2;
        }
        const uint32_t short_starts[] = {0,7,63};
        for (size_t i = 0; i != sizeof(short_starts) / sizeof(short_starts[0]); ++i) {
            if (invoke(op, inaccessible, 0, short_starts[i], 2) != 2)
                fail("short-view no access", short_starts[i], 2, op);
            ++short_views;
        }
        if (invoke(op, inaccessible, 0, UINT32_MAX, 1) != 1 || invoke(op, inaccessible, 0, 0, UINT32_C(2147483648)) != 1)
            fail("range-before-view rejection", UINT32_MAX, 1, op);
        invalid_ranges += 2;
    }
    if (munmap(inaccessible, page) != 0 || attempts != successes + short_views + invalid_ranges) return 2;
    printf("{\"status\":\"PASS\",\"start_counts\":%zu,\"length_counts\":%zu,\"ordinary_ranges\":%zu,\"attempts\":%llu,\"successes\":%llu,\"short_view_no_write\":%llu,\"invalid_range_no_write\":%llu,\"whole_buffer_bytes_compared\":%llu,\"page_size\":%zu,\"placements\":3,\"shapes\":3,\"guest_entries\":0}\n",
           nvalues, nvalues, nvalues * nvalues, (unsigned long long)attempts, (unsigned long long)successes,
           (unsigned long long)short_views, (unsigned long long)invalid_ranges, (unsigned long long)checked_bytes, page);
    return 0;
}
