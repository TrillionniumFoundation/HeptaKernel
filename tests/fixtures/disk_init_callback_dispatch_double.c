/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only original-provider boundary observer.  It deliberately accepts any
 * root lengths and never touches a root unless explicitly configured to do so. */
#include <stddef.h>
#include <stdint.h>

static uint64_t configured_status;
static uint64_t configured_payload;
static uint64_t configured_write;
static uint64_t observed[9];

void configure(uint64_t status, uint64_t payload, uint64_t write_enabled)
{
    configured_status = status;
    configured_payload = payload;
    configured_write = write_enabled;
    for (unsigned int i = 0; i != 9; ++i)
        observed[i] = 0;
}

const uint64_t *observations(void)
{
    return observed;
}

uint64_t native_disk_init_callback_finish(const unsigned char *frame,
                                         size_t frame_bytes,
                                         unsigned char *runtime,
                                         size_t runtime_bytes,
                                         uint64_t frame_address)
{
    observed[0]++;
    observed[1] = (uintptr_t)frame;
    observed[2] = frame_bytes;
    observed[3] = (uintptr_t)runtime;
    observed[4] = runtime_bytes;
    observed[5] = frame_address;
    observed[6] = configured_status;
    observed[7] = configured_payload;
    observed[8] = configured_write;
    if (configured_write && runtime_bytes >= 512) {
        for (unsigned int i = 0; i != 8; ++i)
            runtime[504 + i] = (unsigned char)(configured_payload >> (8 * i));
    }
    return configured_status;
}
