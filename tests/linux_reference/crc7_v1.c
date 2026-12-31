/* SPDX-License-Identifier: GPL-2.0-only */
/* Host ABI adapters around the complete, unmodified pinned Linux C unit. */
#include <stdint.h>
#include <stddef.h>
#include "crc7_v1_locked/lib/crc/crc7.c"

_Static_assert(sizeof(size_t) == 8 && sizeof(u8) == 1, "LP64 byte ABI required");
#define API __attribute__((visibility("default")))

API uint64_t oracle_crc7_be(uint64_t raw_crc, const void *data, uint64_t nbytes)
{
    return crc7_be((u8)raw_crc, data, (size_t)nbytes);
}

API uint64_t oracle_crc7_byte(uint64_t raw_crc, uint64_t raw_byte)
{
    const u8 byte = (u8)raw_byte;
    return crc7_be((u8)raw_crc, &byte, 1);
}
