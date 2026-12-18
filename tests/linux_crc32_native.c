/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "linux_crc32_reference.h"

_Static_assert(CHAR_BIT == 8 && sizeof(size_t) == 8, "LP64 byte views");
extern uint64_t native_linux_crc32_le(uint64_t, const void *, size_t);
extern uint64_t native_linux_crc32_be(uint64_t, const void *, size_t);
extern uint64_t native_linux_crc32c(uint64_t, const void *, size_t);
typedef uint64_t (*native_crc)(uint64_t, const void *, size_t);
static native_crc const functions[3] = {
    native_linux_crc32_le, native_linux_crc32_be, native_linux_crc32c
};
static const uint32_t seeds[7] = {
    0, UINT32_MAX, 1, UINT32_C(0x80000000), UINT32_C(0x12345678),
    UINT32_C(0x55555555), UINT32_C(0xaaaaaaaa)
};
static unsigned char *mapping, *backing, *snapshot;
static size_t page_size, capacity;
static uint64_t attempts, ordinary_calls, streaming_calls, ffi_zero_calls;
static uint64_t vector_cases, reference_calls, polynomial_calls, streaming_splits;
static uint64_t input_bytes, whole_buffer_bytes_compared;
static unsigned active_variant, active_placement;
static uint32_t active_seed;
static size_t active_length, active_split;

static void fail(const char *what, uint64_t expected, uint64_t actual)
{
    fprintf(stderr, "crc fixture: %s variant=%u seed=%08" PRIx32
        " length=%zu placement=%u split=%zu expected=%016" PRIx64
        " actual=%016" PRIx64 "\n", what, active_variant, active_seed,
        active_length, active_placement, active_split, expected, actual);
    exit(1);
}

static uint32_t reverse_bits(uint32_t value, unsigned width)
{
    uint32_t out = 0;
    for (unsigned i = 0; i < width; ++i) {
        out = (out << 1) | (value & 1);
        value >>= 1;
    }
    return out;
}

/* Independent polynomial long division of (state*x^8 + byte*x^32).
 * Dividend degree is at most 39. Every value fits uint64_t. Reflected
 * conventions are converted by reversing both the seed and each input byte. */
static uint32_t polynomial_crc(unsigned variant, uint32_t seed,
                               const unsigned char *data, size_t length)
{
    const int reflected = variant != 1;
    const uint32_t normal = variant == 2 ? UINT32_C(0x1edc6f41)
                                        : UINT32_C(0x04c11db7);
    const uint64_t divisor = (UINT64_C(1) << 32) | normal;
    uint32_t state = reflected ? reverse_bits(seed, 32) : seed;
    for (size_t i = 0; i < length; ++i) {
        uint32_t octet = reflected ? reverse_bits(data[i], 8) : data[i];
        uint64_t remainder = ((uint64_t)state << 8) ^ ((uint64_t)octet << 32);
        for (int bit = 39; bit >= 32; --bit)
            if (remainder & (UINT64_C(1) << bit))
                remainder ^= divisor << (bit - 32);
        state = (uint32_t)remainder;
    }
    ++polynomial_calls;
    return reflected ? reverse_bits(state, 32) : state;
}

static uint32_t reference_crc(unsigned variant, uint32_t seed,
                              const unsigned char *data, size_t length)
{
    ++reference_calls;
    switch (variant) {
    case 0: return crc32_le_base(seed, data, length);
    case 1: return crc32_be_base(seed, data, length);
    case 2: return crc32c_base(seed, data, length);
    default: fail("variant", 2, variant); return 0;
    }
}

static size_t placement(unsigned pos, size_t length)
{
    if (pos == 0) return 0;
    if (pos == 1) return capacity - length;
    return 1;
}

static void prepare(const unsigned char *data, size_t length, unsigned pos)
{
    if (length > 4097) fail("fixture length", 4097, length);
    if (mprotect(backing, capacity, PROT_READ | PROT_WRITE))
        fail("writable fixture", 0, 1);
    for (size_t i = 0; i < capacity; ++i)
        backing[i] = (unsigned char)(0xa5u ^ i ^ length ^ pos);
    if (length) memcpy(backing + placement(pos, length), data, length);
    memcpy(snapshot, backing, capacity);
    if (mprotect(backing, capacity, PROT_READ))
        fail("read-only fixture", 0, 1);
}

/* Every ordinary call checks the whole surrounding read-only allocation. */
static uint32_t invoke(unsigned variant, uint32_t seed,
                       const unsigned char *data, size_t length,
                       uint32_t expected)
{
    active_variant = variant;
    active_seed = seed;
    uint64_t got = functions[variant](seed, data, length);
    ++attempts;
    input_bytes += length;
    if (got != expected) fail("exact raw CRC and u32 carrier", expected, got);
    if (memcmp(backing, snapshot, capacity))
        fail("read-only allocation changed", 0, 1);
    whole_buffer_bytes_compared += capacity;
    return (uint32_t)got;
}

static void check_vector(const unsigned char *data, size_t length,
                         uint32_t seed, int known)
{
    uint32_t answers[3];
    const uint32_t known_raw[3] = {
        UINT32_C(0x340bc6d9), UINT32_C(0x0376e6e7), UINT32_C(0x1cf96d7c)
    };
    active_length = length;
    active_split = 0;
    for (unsigned v = 0; v < 3; ++v) {
        active_variant = v;
        active_seed = seed;
        answers[v] = reference_crc(v, seed, data, length);
        uint32_t independent = polynomial_crc(v, seed, data, length);
        if (answers[v] != independent)
            fail("Linux table versus polynomial division", independent, answers[v]);
        if (known && answers[v] != known_raw[v])
            fail("123456789 raw result", known_raw[v], answers[v]);
    }
    for (unsigned pos = 0; pos < 3; ++pos) {
        active_placement = pos;
        prepare(data, length, pos);
        for (unsigned v = 0; v < 3; ++v) {
            invoke(v, seed, backing + placement(pos, length), length, answers[v]);
            ++ordinary_calls;
        }
    }
    ++vector_cases;
}

static uint32_t random_word(uint32_t *state)
{
    uint32_t value = *state;
    value ^= value << 13;
    value ^= value >> 17;
    value ^= value << 5;
    *state = value;
    return value;
}

static void fill_message(unsigned char *data, size_t length, unsigned pattern)
{
    uint32_t state = UINT32_C(0x63726332) ^ (uint32_t)length;
    for (size_t i = 0; i < length; ++i) {
        if (pattern == 0) data[i] = 0;
        else if (pattern == 1) data[i] = 255;
        else if (pattern == 2) data[i] = (unsigned char)(29 * i + 17);
        else data[i] = (unsigned char)random_word(&state);
    }
}

static void check_stream(const unsigned char *data, size_t length, uint32_t seed)
{
    size_t splits[33], count = 0;
    if (length <= 32) {
        for (size_t at = 0; at <= length; ++at) splits[count++] = at;
    } else {
        splits[count++] = 0;
        splits[count++] = 1;
        splits[count++] = length / 2;
        splits[count++] = length - 1;
        splits[count++] = length;
    }
    active_length = length;
    uint32_t answers[3];
    for (unsigned v = 0; v < 3; ++v) {
        active_variant = v;
        active_seed = seed;
        answers[v] = reference_crc(v, seed, data, length);
        uint32_t independent = polynomial_crc(v, seed, data, length);
        if (answers[v] != independent)
            fail("stream oracle", independent, answers[v]);
    }
    for (unsigned pos = 0; pos < 3; ++pos) {
        active_placement = pos;
        prepare(data, length, pos);
        const unsigned char *p = backing + placement(pos, length);
        for (unsigned v = 0; v < 3; ++v) {
            for (size_t i = 0; i < count; ++i) {
                size_t at = splits[i];
                active_split = at;
                /* First-part oracle is separately evaluated on the fixed bytes. */
                uint32_t prefix = polynomial_crc(v, seed, data, at);
                uint32_t mid = invoke(v, seed, p, at, prefix);
                invoke(v, mid, p + at, length - at, answers[v]);
                streaming_calls += 2;
                ++streaming_splits;
            }
        }
    }
}

int main(void)
{
    long page = sysconf(_SC_PAGESIZE);
    if (page < 64 || page > 1048576) fail("page size", 4096, (uint64_t)page);
    page_size = (size_t)page;
    capacity = ((4097 + 32 + page_size - 1) / page_size) * page_size;
    mapping = mmap(NULL, capacity + 2 * page_size, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapping == MAP_FAILED) fail("mmap", 0, 1);
    backing = mapping + page_size;
    snapshot = malloc(capacity);
    if (!snapshot) fail("snapshot allocation", 0, 1);
    crc32init_le();
    crc32init_be();
    crc32cinit_le();

    unsigned char message[4097];
    size_t lengths[74];
    for (size_t i = 0; i <= 64; ++i) lengths[i] = i;
    const size_t larger[] = {127,128,129,255,256,257,4095,4096,4097};
    memcpy(lengths + 65, larger, sizeof(larger));
    for (size_t i = 0; i < 74; ++i)
        for (unsigned pattern = 0; pattern < 4; ++pattern) {
            fill_message(message, lengths[i], pattern);
            for (size_t s = 0; s < 7; ++s)
                check_vector(message, lengths[i], seeds[s], 0);
        }
    for (unsigned octet = 0; octet < 256; ++octet) {
        message[0] = (unsigned char)octet;
        for (size_t s = 0; s < 7; ++s) check_vector(message, 1, seeds[s], 0);
    }
    check_vector((const unsigned char *)"123456789", 9, UINT32_MAX, 1);

    const size_t stream_lengths[] = {0,1,2,7,8,31,32,33,255,256,257,4097};
    for (size_t i = 0; i < 12; ++i) {
        fill_message(message, stream_lengths[i], 3);
        for (size_t s = 0; s < 7; ++s)
            check_stream(message, stream_lengths[i], seeds[s]);
    }

    /* Explicit no-access FFI controls; zero length never dereferences either
     * the null pointer or the inaccessible outer mapping. */
    active_length = active_split = 0;
    for (unsigned v = 0; v < 3; ++v)
        for (size_t s = 0; s < 7; ++s) {
            const void *pointers[2] = {NULL, mapping};
            for (size_t p = 0; p < 2; ++p) {
                active_variant = v;
                active_seed = seeds[s];
                uint64_t got = functions[v](seeds[s], pointers[p], 0);
                ++attempts;
                ++ffi_zero_calls;
                if (got != seeds[s]) fail("zero-length seed", seeds[s], got);
            }
        }

    if (vector_cases != 3865 || ordinary_calls != 34785 || streaming_calls != 14238 ||
        streaming_splits != 7119 || ffi_zero_calls != 42 || attempts != 49065 ||
        reference_calls != 11847 || polynomial_calls != 18966 || input_bytes != 5607711 ||
        whole_buffer_bytes_compared != UINT64_C(49023) * capacity)
        fail("fixture accounting", 49065, attempts);

    printf("{\"status\":\"PASS\",\"exports\":3,\"ordinary_lengths\":74,"
        "\"patterns\":4,\"seeds\":7,\"placements\":3,\"single_byte_values\":256,"
        "\"vector_cases\":%" PRIu64 ",\"ordinary_calls\":%" PRIu64
        ",\"streaming_calls\":%" PRIu64 ",\"streaming_splits\":%" PRIu64
        ",\"ffi_zero_calls\":%" PRIu64 ",\"attempts\":%" PRIu64
        ",\"linux_reference_calls\":%" PRIu64 ",\"polynomial_calls\":%" PRIu64
        ",\"input_bytes\":%" PRIu64 ",\"whole_buffer_bytes_compared\":%" PRIu64
        ",\"page_size\":%zu,\"capacity\":%zu,\"known_raw_answers\":3,\"guest_entries\":0}\n",
        vector_cases, ordinary_calls, streaming_calls, streaming_splits, ffi_zero_calls,
        attempts, reference_calls, polynomial_calls, input_bytes,
        whole_buffer_bytes_compared, page_size, capacity);
    free(snapshot);
    if (munmap(mapping, capacity + 2 * page_size)) fail("munmap", 0, 1);
    return 0;
}
