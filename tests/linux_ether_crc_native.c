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
#include "linux_ether_crc_reference.h"

_Static_assert(CHAR_BIT == 8 && sizeof(size_t) == 8, "LP64 byte views");
extern uint64_t native_linux_ether_crc(const void *, size_t);
extern uint64_t native_linux_ether_crc_le(const void *, size_t);
typedef uint64_t (*native_ether_crc)(const void *, size_t);
static native_ether_crc const functions[2] = {
    native_linux_ether_crc, native_linux_ether_crc_le
};
static unsigned char *mapping, *backing, *snapshot;
static size_t page_size, capacity, active_length;
static unsigned active_variant, active_placement;
static uint64_t attempts, vector_cases, ordinary_calls, ffi_zero_calls;
static uint64_t reference_calls, polynomial_calls, input_bytes;
static uint64_t whole_buffer_bytes_compared;

static void fail(const char *what, uint64_t expected, uint64_t actual)
{
    fprintf(stderr, "ether crc fixture: %s vector=%" PRIu64
        " variant=%u length=%zu placement=%u expected=%016" PRIx64
        " actual=%016" PRIx64 "\n", what, vector_cases, active_variant,
        active_length, active_placement, expected, actual);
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

/* Independent MSB polynomial division. The fixed all-one seed is invariant
 * under bit reversal. Reverse each byte on input; the final MSB state equals
 * ether_crc, while reversing that state gives ether_crc_le. */
static uint32_t polynomial_ether_crc(const unsigned char *data, size_t length)
{
    const uint64_t divisor = (UINT64_C(1) << 32) | UINT64_C(0x04c11db7);
    uint32_t state = UINT32_MAX;
    for (size_t i = 0; i < length; ++i) {
        uint32_t octet = reverse_bits(data[i], 8);
        uint64_t remainder = ((uint64_t)state << 8) ^ ((uint64_t)octet << 32);
        for (int bit = 39; bit >= 32; --bit)
            if (remainder & (UINT64_C(1) << bit))
                remainder ^= divisor << (bit - 32);
        state = (uint32_t)remainder;
    }
    ++polynomial_calls;
    return state;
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

static void invoke(unsigned variant, const unsigned char *data,
                   size_t length, uint32_t expected)
{
    active_variant = variant;
    uint64_t got = functions[variant](data, length);
    ++attempts;
    ++ordinary_calls;
    input_bytes += length;
    if (got != expected) fail("exact CRC and full zero-extended carrier", expected, got);
    if (memcmp(backing, snapshot, capacity))
        fail("read-only allocation changed", 0, 1);
    whole_buffer_bytes_compared += capacity;
}

static void check_vector(const unsigned char *data, size_t length, int known)
{
    active_length = length;
    uint32_t answers[2] = {ether_crc(length, data), ether_crc_le(length, data)};
    reference_calls += 2;
    uint32_t independent = polynomial_ether_crc(data, length);
    uint32_t oracle[2] = {independent, reverse_bits(independent, 32)};
    const uint32_t known_raw[2] = {
        UINT32_C(0x9b63d02c), UINT32_C(0x340bc6d9)
    };
    for (unsigned v = 0; v < 2; ++v) {
        active_variant = v;
        if (answers[v] != oracle[v])
            fail("Linux macros versus polynomial division", oracle[v], answers[v]);
        if (known && answers[v] != known_raw[v])
            fail("123456789 raw result", known_raw[v], answers[v]);
    }
    for (unsigned pos = 0; pos < 3; ++pos) {
        active_placement = pos;
        prepare(data, length, pos);
        for (unsigned v = 0; v < 2; ++v)
            invoke(v, backing + placement(pos, length), length, answers[v]);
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
    uint32_t state = UINT32_C(0x65746872) ^ (uint32_t)length;
    for (size_t i = 0; i < length; ++i) {
        if (pattern == 0) data[i] = 0;
        else if (pattern == 1) data[i] = 255;
        else if (pattern == 2) data[i] = (unsigned char)(29 * i + 17);
        else data[i] = (unsigned char)random_word(&state);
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

    unsigned char message[4097];
    size_t lengths[74];
    for (size_t i = 0; i <= 64; ++i) lengths[i] = i;
    const size_t larger[] = {127,128,129,255,256,257,4095,4096,4097};
    memcpy(lengths + 65, larger, sizeof(larger));
    for (size_t i = 0; i < 74; ++i)
        for (unsigned pattern = 0; pattern < 4; ++pattern) {
            fill_message(message, lengths[i], pattern);
            check_vector(message, lengths[i], 0);
        }
    for (unsigned octet = 0; octet < 256; ++octet) {
        message[0] = (unsigned char)octet;
        check_vector(message, 1, 0);
    }
    for (unsigned word = 0; word < 65536; ++word) {
        message[0] = (unsigned char)word;
        message[1] = (unsigned char)(word >> 8);
        check_vector(message, 2, 0);
    }
    static const unsigned char macs[6][6] = {
        {0,0,0,0,0,0}, {255,255,255,255,255,255},
        {1,0,0x5e,0,0,1}, {0x33,0x33,0,0,0,1},
        {2,0,0,0,0,1}, {1,0x80,0xc2,0,0,0}
    };
    for (size_t i = 0; i < 6; ++i) check_vector(macs[i], 6, 0);
    check_vector((const unsigned char *)"123456789", 9, 1);

    /* A borrowed view with zero length must not load even a null or
     * inaccessible carrier. These controls do not admit nonzero bad views. */
    active_length = 0;
    const void *pointers[2] = {NULL, mapping};
    for (unsigned v = 0; v < 2; ++v)
        for (size_t p = 0; p < 2; ++p) {
            active_variant = v;
            active_placement = (unsigned)p;
            uint64_t got = functions[v](pointers[p], 0);
            ++attempts;
            ++ffi_zero_calls;
            if (got != UINT32_MAX) fail("zero-length all-one state", UINT32_MAX, got);
        }
    if (vector_cases != 66095 || ordinary_calls != 396570 ||
        ffi_zero_calls != 4 || attempts != 396574 ||
        reference_calls != 132190 || polynomial_calls != 66095 ||
        input_bytes != 1160718 ||
        whole_buffer_bytes_compared != UINT64_C(396570) * capacity)
        fail("fixture accounting", 396574, attempts);

    free(snapshot);
    if (munmap(mapping, capacity + 2 * page_size)) fail("munmap", 0, 1);
    printf("{\"status\":\"PASS\",\"exports\":2,\"ordinary_lengths\":74,"
        "\"patterns\":4,\"placements\":3,\"single_byte_values\":256,"
        "\"two_byte_values\":65536,\"mac_vectors\":6,"
        "\"vector_cases\":%" PRIu64 ",\"ordinary_calls\":%" PRIu64
        ",\"ffi_zero_calls\":%" PRIu64 ",\"attempts\":%" PRIu64
        ",\"linux_reference_calls\":%" PRIu64 ",\"polynomial_calls\":%" PRIu64
        ",\"input_bytes\":%" PRIu64 ",\"whole_buffer_bytes_compared\":%" PRIu64
        ",\"page_size\":%zu,\"capacity\":%zu,\"known_raw_answers\":2,\"guest_entries\":0}\n",
        vector_cases, ordinary_calls, ffi_zero_calls, attempts, reference_calls,
        polynomial_calls, input_bytes, whole_buffer_bytes_compared, page_size, capacity);
    return 0;
}
