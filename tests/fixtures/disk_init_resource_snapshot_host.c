// SPDX-License-Identifier: GPL-2.0-only
// Host-only substitute for the two-view atomic disk reader.
#include <stdint.h>
#include <stddef.h>

uint64_t snapshot_calls;
uint64_t snapshot_status;

uint64_t native_disk_init_snapshot_views(uint64_t *runtime, size_t length,
                                          uint64_t *control, size_t extent)
{
    ++snapshot_calls;
    if (length != 512 || extent != 256 || runtime[2] != 3 || runtime[18] != 1)
        return UINT64_C(0xbadcafef00d00001);
    for (unsigned i = 0; i < 32; ++i)
        if (control[i])
            return UINT64_C(0xbadcafef00d00002);
    control[0] = 1;
    if (!snapshot_status) {
        runtime[2] = 4;
        ++runtime[7];
    }
    return snapshot_status;
}
