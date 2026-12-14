/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only descriptor import observer; no LIDT, LTR or physical ownership claim. */
#include <stddef.h>
#include <stdint.h>

static const unsigned char *request_root;
static unsigned char *startup_root;
static unsigned char *observation_root;
static uint32_t configured_status;
static uint64_t configured_payload;
static uint64_t observed[20];

static uint64_t read_word(const unsigned char *p)
{
    uint64_t value = 0;
    for (unsigned int i = 0; i != 8; ++i)
        value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static void write_word(unsigned char *p, uint64_t value)
{
    for (unsigned int i = 0; i != 8; ++i)
        p[i] = (unsigned char)(value >> (8 * i));
}

void configure(void *request, void *startup, void *observation,
               uint32_t status, uint64_t payload)
{
    request_root = request;
    startup_root = startup;
    observation_root = observation;
    configured_status = status;
    configured_payload = payload;
    for (unsigned int i = 0; i != 20; ++i)
        observed[i] = 0;
}

const uint64_t *observations(void)
{
    return observed;
}

uint32_t native_disk_init_descriptor_tables(const unsigned char *request, size_t request_bytes,
                                            unsigned char *tables, size_t tables_bytes,
                                            unsigned char *gdt, size_t gdt_bytes)
{
    uint64_t errors = 0;
    errors |= (uint64_t)(request != request_root);
    errors |= (uint64_t)(request_bytes != 2128) << 1;
    errors |= (uint64_t)(tables != startup_root + 151552) << 2;
    errors |= (uint64_t)(tables_bytes != 4200) << 3;
    errors |= (uint64_t)(gdt != startup_root) << 4;
    errors |= (uint64_t)(gdt_bytes != 72) << 5;
    observed[0]++;
    observed[1] |= errors;
    observed[2] = read_word(observation_root);
    observed[3] = read_word(observation_root + 8);
    observed[4] = request_bytes;
    observed[5] = tables_bytes;
    observed[6] = gdt_bytes;
    observed[7] = (uintptr_t)request_root;
    observed[8] = (uintptr_t)startup_root;
    observed[9] = (uintptr_t)observation_root;
    observed[10] = (uintptr_t)request;
    observed[11] = (uintptr_t)tables;
    observed[12] = (uintptr_t)gdt;
    observed[13] = configured_status;
    if (errors)
        return UINT32_C(0xdeadbeef);
    observed[14] = read_word(request);
    observed[15] = read_word(request + 2120);
    observed[16] = read_word(tables);
    observed[17] = read_word(tables + 4192);
    observed[18] = read_word(gdt);
    observed[19] = read_word(gdt + 64);
    /* Retain distinct effects even when the selected u32 status is nonzero. */
    write_word(tables, configured_payload);
    write_word(tables + 4096, UINT64_C(0x0123456789abcdef) ^ configured_status);
    write_word(tables + 4192, UINT64_C(0xfedcba9876543210));
    write_word(gdt, UINT64_C(0x8000000100000000) | configured_status);
    write_word(gdt + 32, configured_payload ^ UINT64_MAX);
    write_word(gdt + 64, configured_payload + configured_status);
    return configured_status;
}
