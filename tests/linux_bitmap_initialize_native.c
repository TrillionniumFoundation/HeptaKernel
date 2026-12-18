/* SPDX-License-Identifier: GPL-2.0-only */
/* Byte-result oracle for the 64-bit bitmap_zero/bitmap_fill storage contract. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern uint32_t native_linux_bitmap_zero(unsigned char *, size_t, uint32_t);
extern uint32_t native_linux_bitmap_fill(unsigned char *, size_t, uint32_t);

static uint64_t attempts, successes, short_views, invalid_counts, checked_bytes;

static void fail(const char *reason, uint32_t bits, unsigned op, unsigned placement, unsigned shape)
{
    fprintf(stderr, "%s nbits=%u op=%u placement=%u shape=%u\n", reason, bits, op, placement, shape);
    exit(1);
}

static uint32_t invoke(unsigned op, unsigned char *destination, size_t available, uint32_t bits)
{
    ++attempts;
    return op ? native_linux_bitmap_fill(destination, available, bits)
              : native_linux_bitmap_zero(destination, available, bits);
}

static void ordinary_case(uint32_t bits, unsigned op, unsigned placement, unsigned shape, size_t page)
{
    /* Widen before rounding; the large-count rejection is tested separately. */
    size_t required = (size_t)(((uint64_t)bits + 63u) / 64u) * 8u;
    if (shape == 2 && required == 0)
        return;
    size_t available = shape == 0 ? required : shape == 1 ? required + 13u : required - 1u;
    size_t capacity = ((required + 32u + page - 1u) / page) * page;
    size_t mapping_size = capacity + 2u * page;
    unsigned char *mapping = mmap(NULL, mapping_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED)
        fail("mmap", bits, op, placement, shape);
    unsigned char *body = mapping + page;
    if (mprotect(body, capacity, PROT_READ | PROT_WRITE) != 0)
        fail("mprotect", bits, op, placement, shape);
    unsigned char *expected = malloc(capacity);
    if (expected == NULL)
        fail("malloc", bits, op, placement, shape);
    for (size_t i = 0; i < capacity; ++i)
        body[i] = (unsigned char)(17u + 37u * i + 11u * bits + 53u * op + 7u * shape);
    memcpy(expected, body, capacity);
    size_t offset = placement == 0 ? 0 : placement == 1 ? capacity - available : 1u;
    unsigned char *destination = body + offset;
    uint32_t expected_status = shape == 2 ? 2u : 0u;
    if (expected_status == 0)
        memset(expected + offset, op ? 255 : 0, required);
    uint32_t status = invoke(op, destination, available, bits);
    if (status != expected_status)
        fail("status", bits, op, placement, shape);
    if (memcmp(body, expected, capacity) != 0)
        fail("whole-buffer bytes", bits, op, placement, shape);
    checked_bytes += capacity;
    if (status == 0)
        ++successes;
    else
        ++short_views;
    free(expected);
    if (munmap(mapping, mapping_size) != 0)
        fail("munmap", bits, op, placement, shape);
}

static void rejected_count(uint32_t bits, uint32_t expected_status)
{
    for (unsigned op = 0; op != 2; ++op) {
        unsigned char actual[64], expected[64];
        for (size_t i = 0; i != sizeof(actual); ++i)
            actual[i] = (unsigned char)(i * 29u + 91u);
        memcpy(expected, actual, sizeof(actual));
        uint32_t status = invoke(op, actual, sizeof(actual), bits);
        if (status != expected_status || memcmp(actual, expected, sizeof(actual)) != 0)
            fail("large-count no-write", bits, op, 0, 0);
        checked_bytes += sizeof(actual);
        if (status == 1)
            ++invalid_counts;
        else
            ++short_views;
    }
}

int main(void)
{
    long page_value = sysconf(_SC_PAGESIZE);
    if (page_value <= 0 || (unsigned long)page_value > 1048576u)
        return 2;
    size_t page = (size_t)page_value;
    const uint32_t edge_counts[] = {255,256,257,511,512,513,4095,4096,4097,65535,65536,65537};
    unsigned count_count = 0;
    for (uint32_t bits = 0; bits != 194; ++bits) {
        ++count_count;
        for (unsigned op = 0; op != 2; ++op)
            for (unsigned placement = 0; placement != 3; ++placement)
                for (unsigned shape = 0; shape != 3; ++shape)
                    ordinary_case(bits, op, placement, shape, page);
    }
    for (size_t i = 0; i != sizeof(edge_counts) / sizeof(edge_counts[0]); ++i) {
        ++count_count;
        for (unsigned op = 0; op != 2; ++op)
            for (unsigned placement = 0; placement != 3; ++placement)
                for (unsigned shape = 0; shape != 3; ++shape)
                    ordinary_case(edge_counts[i], op, placement, shape, page);
    }
    for (uint64_t bits = UINT64_C(4294967233); bits <= UINT32_MAX; ++bits)
        rejected_count((uint32_t)bits, 1);
    rejected_count(UINT32_C(4294967168), 2);
    rejected_count(UINT32_C(4294967231), 2);
    rejected_count(UINT32_C(4294967232), 2);
    unsigned char *inaccessible = mmap(NULL, page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (inaccessible == MAP_FAILED)
        return 2;
    for (unsigned op = 0; op != 2; ++op) {
        if (invoke(op, NULL, 0, 0) != 0 || invoke(op, inaccessible, 0, 0) != 0)
            fail("zero-length no access", 0, op, 0, 0);
        successes += 2;
        if (invoke(op, inaccessible, 0, 1) != 2)
            fail("empty view no access", 1, op, 0, 0);
        ++short_views;
        if (invoke(op, inaccessible, 0, UINT32_MAX) != 1)
            fail("count-before-view rejection", UINT32_MAX, op, 0, 0);
        ++invalid_counts;
    }
    if (munmap(inaccessible, page) != 0)
        return 2;
    if (attempts != successes + short_views + invalid_counts)
        return 2;
    printf("{\"status\":\"PASS\",\"ordinary_bit_counts\":%u,\"attempts\":%llu,\"successes\":%llu,\"short_view_no_write\":%llu,\"invalid_count_no_write\":%llu,\"whole_buffer_bytes_compared\":%llu,\"placements\":3,\"shapes\":3,\"guest_entries\":0}\n",
           count_count, (unsigned long long)attempts, (unsigned long long)successes,
           (unsigned long long)short_views, (unsigned long long)invalid_counts,
           (unsigned long long)checked_bytes);
    return 0;
}
