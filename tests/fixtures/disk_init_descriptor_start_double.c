/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only import observer. The assembly wrapper deliberately leaves the
 * unspecified high 32 result bits dirty; the declared provider result is u32. */
#include <stddef.h>
#include <stdint.h>

static const unsigned char *request_root;
static unsigned char *aggregate_root;
static unsigned char *gdt_root;
static uint32_t configured_status;
static uint64_t configured_payload;
static uint64_t observed[18];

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

void configure(const void *request, void *aggregate, void *gdt,
               uint32_t status, uint64_t payload)
{
    request_root = request;
    aggregate_root = aggregate;
    gdt_root = gdt;
    configured_status = status;
    configured_payload = payload;
    for (unsigned int i = 0; i != 18; ++i)
        observed[i] = 0;
}

const uint64_t *observations(void)
{
    return observed;
}

uint32_t descriptor_provider_observer(const unsigned char *request, size_t request_bytes,
                                     unsigned char *tables, size_t tables_bytes,
                                     unsigned char *gdt, size_t gdt_bytes)
{
    uint64_t errors = 0;
    errors |= (uint64_t)(request != request_root);
    errors |= (uint64_t)(request_bytes != 2128) << 1;
    errors |= (uint64_t)(tables != aggregate_root) << 2;
    errors |= (uint64_t)(tables_bytes != 4200) << 3;
    errors |= (uint64_t)(gdt != gdt_root) << 4;
    errors |= (uint64_t)(gdt_bytes != 72) << 5;
    observed[0]++;
    observed[1] |= errors;
    observed[2] = read_word(aggregate_root + 4200);
    observed[3] = read_word(aggregate_root + 4208);
    observed[4] = request_bytes;
    observed[5] = tables_bytes;
    observed[6] = gdt_bytes;
    observed[13] = (uintptr_t)request;
    observed[14] = (uintptr_t)tables;
    observed[15] = (uintptr_t)gdt;
    observed[16] = configured_status;
    observed[17] = configured_payload;
    if (errors)
        return UINT32_C(0xdeadbeef);
    observed[7] = read_word(request);
    observed[8] = read_word(request + 2120);
    observed[9] = read_word(tables);
    observed[10] = read_word(tables + 4192);
    observed[11] = read_word(gdt);
    observed[12] = read_word(gdt + 64);
    /* These effects survive both success and refusal; there is no rollback. */
    write_word(tables, configured_payload);
    write_word(tables + 4192, UINT64_MAX ^ configured_status);
    write_word(gdt + 64, configured_payload ^ UINT64_C(0xa5a55a5af00f0ff0));
    return configured_status;
}
