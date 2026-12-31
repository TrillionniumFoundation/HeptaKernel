/* SPDX-License-Identifier: GPL-2.0-only */
/* Host ABI adapters around the unchanged original generic translation unit. */
#include <stdint.h>
#include <stddef.h>
#ifdef CONFIG_CRC32_ARCH
#error "The original-C reference requires the generic configuration"
#endif
#include "crc32_v1_locked/lib/crc/crc32-main.c"

_Static_assert(sizeof(size_t) == 8 && sizeof(u32) == 4, "LP64/u32 ABI required");
#define API __attribute__((visibility("default")))

API uint64_t oracle_crc32_le(uint64_t raw_seed, const void *data, uint64_t nbytes)
{
    return crc32_le((u32)raw_seed, data, (size_t)nbytes);
}

API uint64_t oracle_crc32_be(uint64_t raw_seed, const void *data, uint64_t nbytes)
{
    return crc32_be((u32)raw_seed, data, (size_t)nbytes);
}

API uint64_t oracle_crc32c(uint64_t raw_seed, const void *data, uint64_t nbytes)
{
    return crc32c((u32)raw_seed, data, (size_t)nbytes);
}
