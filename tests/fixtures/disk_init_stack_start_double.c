/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only import observer. This is not a kernel provider or HIA credit. */
#include <stddef.h>
#include <stdint.h>

static unsigned char *runtime_root, *startup_root, *page_root;
static uint32_t configured_status;
static uint64_t configured_rsp, configured_payload;
static uint64_t observed[16];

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

void configure(void *runtime, void *startup, void *page, uint32_t status,
               uint64_t rsp, uint64_t payload)
{
    runtime_root = runtime;
    startup_root = startup;
    page_root = page;
    configured_status = status;
    configured_rsp = rsp;
    configured_payload = payload;
    for (unsigned int i = 0; i != 16; ++i)
        observed[i] = 0;
}

const uint64_t *observations(void)
{
    return observed;
}

uint32_t native_disk_exec_stack(const unsigned char *request, size_t request_bytes,
                               unsigned char *page, size_t page_bytes,
                               unsigned char *receipt, size_t receipt_bytes)
{
    uint64_t errors = 0;
    errors |= (uint64_t)(request != startup_root + 32);
    errors |= (uint64_t)(request_bytes != 40) << 1;
    errors |= (uint64_t)(page != page_root) << 2;
    errors |= (uint64_t)(page_bytes != 4096) << 3;
    errors |= (uint64_t)(receipt != startup_root + 72) << 4;
    errors |= (uint64_t)(receipt_bytes != 16) << 5;
    observed[0]++;
    observed[1] |= errors;
    observed[2] = read_word(runtime_root + 16);
    observed[3] = read_word(runtime_root + 96);
    observed[4] = read_word(runtime_root + 176);
    observed[5] = request_bytes;
    observed[6] = page_bytes;
    observed[7] = receipt_bytes;
    observed[12] = (uintptr_t)runtime_root;
    observed[13] = (uintptr_t)startup_root;
    observed[14] = (uintptr_t)page_root;
    observed[15] = configured_status;
    if (errors)
        return UINT32_C(0xdeadbeef);
    observed[8] = read_word(request);
    observed[9] = read_word(request + 32);
    observed[10] = read_word(receipt);
    observed[11] = read_word(receipt + 8);
    /* Deliberate writes also occur on refusal. They prove the caller neither
     * rolls back nor silently replaces a provider's effects. */
    page[0] = 0xa1;
    page[2047] = 0xb2;
    page[4095] = 0xc3;
    write_word(receipt, configured_rsp);
    write_word(receipt + 8, configured_payload);
    return configured_status;
}
