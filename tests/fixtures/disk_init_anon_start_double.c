/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only import observer. It executes no privileged provider body. */
#include <stddef.h>
#include <stdint.h>

static unsigned char *system_root;
static unsigned char *observation_root;
static uint64_t configured_status;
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

void configure(void *system, void *observation, uint64_t status, uint64_t payload)
{
    system_root = system;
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

uint64_t native_disk_init_anon_init(const unsigned char *pool, size_t pool_bytes,
                                   const unsigned char *claim, size_t claim_bytes,
                                   unsigned char *context, size_t context_bytes)
{
    uint64_t errors = 0;
    errors |= (uint64_t)(pool != system_root + 40960);
    errors |= (uint64_t)(pool_bytes != 12288) << 1;
    errors |= (uint64_t)(claim != system_root + 53312) << 2;
    errors |= (uint64_t)(claim_bytes != 12288) << 3;
    errors |= (uint64_t)(context != system_root) << 4;
    errors |= (uint64_t)(context_bytes != 40960) << 5;
    observed[0]++;
    observed[1] |= errors;
    observed[2] = read_word(observation_root);
    observed[3] = read_word(observation_root + 8);
    observed[4] = pool_bytes;
    observed[5] = claim_bytes;
    observed[6] = context_bytes;
    observed[13] = (uintptr_t)system_root;
    observed[14] = (uintptr_t)observation_root;
    observed[15] = configured_status;
    observed[16] = (uintptr_t)pool;
    observed[17] = (uintptr_t)claim;
    observed[18] = (uintptr_t)context;
    observed[19] = read_word(system_root + 53248);
    if (errors)
        return UINT64_C(0xdeadbeefcafef00d);
    observed[7] = read_word(pool);
    observed[8] = read_word(pool + 12280);
    observed[9] = read_word(claim);
    observed[10] = read_word(claim + 12280);
    observed[11] = read_word(context);
    observed[12] = read_word(context + 40952);
    /* The caller must preserve these effects for every selected u64 result. */
    write_word(context, configured_payload);
    write_word(context + 8192, UINT64_MAX ^ configured_status);
    write_word(context + 40952, UINT64_C(0xfedcba9876543210));
    return configured_status;
}
