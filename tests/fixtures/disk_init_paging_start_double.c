/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only page-table import observer; no CR3, TLB or physical ownership claim. */
#include <stddef.h>
#include <stdint.h>

static unsigned char *startup_root;
static unsigned char *receipt_root;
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

void configure(void *startup, void *receipt, uint32_t status, uint64_t payload)
{
    startup_root = startup;
    receipt_root = receipt;
    configured_status = status;
    configured_payload = payload;
    for (unsigned int i = 0; i != 20; ++i)
        observed[i] = 0;
}

const uint64_t *observations(void)
{
    return observed;
}

uint32_t native_disk_init_user_paging(const unsigned char *request, size_t request_bytes,
                                     unsigned char *tables, size_t tables_bytes,
                                     unsigned char *receipt, size_t receipt_bytes)
{
    uint64_t errors = 0;
    errors |= (uint64_t)(request != startup_root + 57264);
    errors |= (uint64_t)(request_bytes != 320) << 1;
    errors |= (uint64_t)(tables != startup_root + 126896) << 2;
    errors |= (uint64_t)(tables_bytes != 24576) << 3;
    errors |= (uint64_t)(receipt != receipt_root) << 4;
    errors |= (uint64_t)(receipt_bytes != 32) << 5;
    observed[0]++;
    observed[1] |= errors;
    observed[2] = read_word(startup_root + 272);
    observed[3] = read_word(startup_root + 280);
    observed[4] = request_bytes;
    observed[5] = tables_bytes;
    observed[6] = receipt_bytes;
    observed[7] = (uintptr_t)startup_root;
    observed[8] = (uintptr_t)receipt_root;
    observed[9] = (uintptr_t)request;
    observed[10] = (uintptr_t)tables;
    observed[11] = (uintptr_t)receipt;
    observed[12] = configured_status;
    observed[19] = read_word(startup_root + 48);
    if (errors)
        return UINT32_C(0xdeadbeef);
    observed[13] = read_word(request);
    observed[14] = read_word(request + 312);
    observed[15] = read_word(tables);
    observed[16] = read_word(tables + 24568);
    observed[17] = read_word(receipt);
    observed[18] = read_word(receipt + 24);
    /* Preserve these distinct effects even when the selected u32 status is nonzero. */
    write_word(tables, configured_payload);
    write_word(tables + 8192, UINT64_C(0x0123456789abcdef) ^ configured_status);
    write_word(tables + 24568, UINT64_C(0xfedcba9876543210));
    write_word(receipt, UINT64_C(0x8000000100000000) | configured_status);
    write_word(receipt + 8, configured_payload ^ UINT64_MAX);
    write_word(receipt + 16, configured_status ^ UINT64_C(0xf00dcafe12345678));
    write_word(receipt + 24, configured_payload + configured_status);
    return configured_status;
}
