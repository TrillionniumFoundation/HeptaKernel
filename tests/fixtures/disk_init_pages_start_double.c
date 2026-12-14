/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only import observer; never a kernel implementation. */
#include <stddef.h>
#include <stdint.h>

static unsigned char *runtime_root;
static unsigned char *late_root;
static unsigned char *page_root;
static uint32_t configured_status;
static uint64_t configured_payload;
static uint64_t observed[24];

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

void configure(void *runtime, void *late, void *pages, uint32_t status, uint64_t payload)
{
    runtime_root = runtime;
    late_root = late;
    page_root = pages;
    configured_status = status;
    configured_payload = payload;
    for (unsigned int i = 0; i != 24; ++i)
        observed[i] = 0;
}

const uint64_t *observations(void)
{
    return observed;
}

uint32_t native_disk_init_elf_pages(unsigned char *envelope, size_t envelope_bytes,
                                   unsigned char *pages, size_t page_bytes,
                                   unsigned char *work, size_t work_bytes)
{
    uint64_t file_bytes = read_word(runtime_root + 160);
    uint64_t errors = 0;
    errors |= (uint64_t)(envelope != late_root + 1216);
    errors |= (uint64_t)(envelope_bytes != file_bytes + 40) << 1;
    errors |= (uint64_t)(pages != page_root) << 2;
    errors |= (uint64_t)(page_bytes != 20480) << 3;
    errors |= (uint64_t)(work != late_root + 160) << 4;
    errors |= (uint64_t)(work_bytes != 488) << 5;
    observed[0]++;
    observed[1] |= errors;
    observed[2] = read_word(runtime_root + 16);
    observed[3] = read_word(late_root + 752);
    observed[4] = read_word(late_root + 760);
    observed[5] = file_bytes;
    observed[6] = read_word(runtime_root + 80);
    observed[7] = read_word(runtime_root + 88);
    observed[8] = read_word(runtime_root + 208);
    observed[9] = envelope_bytes;
    observed[10] = page_bytes;
    observed[11] = work_bytes;
    observed[12] = read_word(late_root + 624);
    observed[13] = read_word(late_root + 632);
    observed[14] = read_word(late_root + 616);
    observed[18] = (uintptr_t)envelope;
    observed[19] = (uintptr_t)work;
    observed[20] = (uintptr_t)pages;
    observed[21] = configured_status;
    observed[22] = (uintptr_t)runtime_root;
    observed[23] = (uintptr_t)late_root;
    if (errors)
        return UINT32_C(0xdeadbeef);
    observed[15] = read_word(envelope);
    observed[16] = read_word(work);
    observed[17] = read_word(pages);
    /* Keep all provider effects even when the selected result is nonzero. */
    write_word(envelope, configured_payload);
    envelope[envelope_bytes - 1] ^= 0x5c;
    write_word(work, configured_payload ^ UINT64_C(0x123456789abcdef0));
    write_word(work + 464, configured_payload + 1);
    write_word(work + 472, configured_payload + 2);
    write_word(work + 456, configured_payload + 3);
    write_word(work + 480, configured_status);
    write_word(pages, configured_payload ^ UINT64_C(0x8877665544332211));
    pages[20479] ^= 0x81;
    return configured_status;
}
