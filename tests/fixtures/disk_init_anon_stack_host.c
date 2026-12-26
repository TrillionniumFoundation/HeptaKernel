// SPDX-License-Identifier: GPL-2.0-only
// Stand in only for the privileged VM initialization boundary.
#include <stdint.h>

uint64_t anon_trace[7];
uint64_t anon_result;

uint64_t native_disk_init_anon_init(const uint8_t *pool, uint64_t pool_bytes,
                                    const uint8_t *claim, uint64_t claim_bytes,
                                    uint8_t *context, uint64_t context_bytes)
{
    anon_trace[0]++;
    anon_trace[1] = (uintptr_t)pool;
    anon_trace[2] = pool_bytes;
    anon_trace[3] = (uintptr_t)claim;
    anon_trace[4] = claim_bytes;
    anon_trace[5] = (uintptr_t)context;
    anon_trace[6] = context_bytes;
    if (pool_bytes == 12288 && claim_bytes == 12288 && context_bytes == 40960) {
        context[0] = pool[0] ^ claim[0];
        context[40959] = pool[12287] ^ claim[12287];
    }
    return anon_result;
}
