// SPDX-License-Identifier: GPL-2.0-only
// The two privileged terminals are represented only by recording stubs.
#include <stdint.h>

uint64_t observations[4];
uint64_t statuses[2];

uint64_t native_disk_init_cr3_reload(uint64_t expected, uint64_t actual, uint64_t bits)
{
    observations[0] = observations[0] * 10 + 1;
    observations[1] = expected;
    observations[2] = actual;
    observations[3] = bits;
    return statuses[0];
}

uint64_t native_disk_init_pic_mask_all(void)
{
    observations[0] = observations[0] * 10 + 2;
    return statuses[1];
}
