/* SPDX-License-Identifier: GPL-2.0-only */
/* Host ABI adapters; the complete original C selects its generic backend. */
#include <stdint.h>
#include <stddef.h>
#include "crc64_v1_locked/lib/crc/crc64-main.c"

_Static_assert(sizeof(size_t) == 8 && sizeof(u64) == 8, "LP64 CRC64 ABI required");
#define API __attribute__((visibility("default")))

API uint64_t oracle_crc64_be(uint64_t seed, const void *data, uint64_t nbytes)
{
    return crc64_be(seed, data, (size_t)nbytes);
}

API uint64_t oracle_crc64_nvme(uint64_t seed, const void *data, uint64_t nbytes)
{
    return crc64_nvme(seed, data, (size_t)nbytes);
}
