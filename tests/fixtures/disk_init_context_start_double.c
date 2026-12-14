/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only import observer; never a kernel implementation. */
#include <stddef.h>
#include <stdint.h>

static const unsigned char *request_root;
static unsigned char *late_root;
static uint32_t configured_status;
static uint64_t configured_payload;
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

void configure(const void *request, void *late, uint32_t status, uint64_t payload)
{
    request_root = request;
    late_root = late;
    configured_status = status;
    configured_payload = payload;
    for (unsigned int i = 0; i != 16; ++i)
        observed[i] = 0;
}

const uint64_t *observations(void)
{
    return observed;
}

uint32_t native_disk_init_user_context(const unsigned char *request, size_t request_bytes,
                                      const unsigned char *startup, size_t startup_bytes,
                                      unsigned char *context, size_t context_bytes)
{
    uint64_t errors = 0;
    errors |= (uint64_t)(request != request_root);
    errors |= (uint64_t)(request_bytes != 80) << 1;
    errors |= (uint64_t)(startup != late_root + 464) << 2;
    errors |= (uint64_t)(startup_bytes != 88) << 3;
    errors |= (uint64_t)(context != late_root) << 4;
    errors |= (uint64_t)(context_bytes != 192) << 5;
    observed[0]++;
    observed[1] |= errors;
    observed[2] = read_word(late_root + 1264);
    observed[3] = read_word(late_root + 1272);
    observed[4] = request_bytes;
    observed[5] = startup_bytes;
    observed[6] = context_bytes;
    observed[13] = (uintptr_t)request_root;
    observed[14] = (uintptr_t)late_root;
    observed[15] = configured_status;
    if (errors)
        return UINT32_C(0xdeadbeef);
    observed[7] = read_word(request);
    observed[8] = read_word(request + 72);
    observed[9] = read_word(startup);
    observed[10] = read_word(startup + 72);
    observed[11] = read_word(context);
    observed[12] = read_word(context + 184);
    /* Preserve these effects even when the selected result is nonzero. */
    write_word(context, configured_payload);
    write_word(context + 88, UINT64_MAX ^ configured_status);
    write_word(context + 184, UINT64_C(0xfedcba9876543210));
    return configured_status;
}
