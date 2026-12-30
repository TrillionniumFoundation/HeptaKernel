/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Metadata-only admission; all conversion and destination writes use original Linux C. */
#include <linux/types.h>

#pragma GCC visibility push(hidden)
#include "base64_v1_locked/lib/base64.c"
#pragma GCC visibility pop

_Static_assert(BASE64_STD == 0 && BASE64_URLSAFE == 1 && BASE64_IMAP == 2,
               "The retained original enum must match the versioned ABI");
_Static_assert(sizeof(enum base64_variant) == 4, "Four-byte original enum required");

#define HIA_BAD_SHAPE 18446744073709551360ULL
#define HIA_MAX_SOURCE 2147483647ULL
#define HIA_MAX_DESTINATION 9223372036854775807ULL
static volatile u32 base64_v1_original_entries;

__attribute__((visibility("default")))
u64 reference_linux_base64_encode_v1(const u8 *source, u64 source_length,
                                     u8 *destination, u64 destination_length,
                                     u64 padding, u64 variant)
{
    u64 quotient, remainder, required;

    base64_v1_original_entries = 0;
    if (source_length > HIA_MAX_SOURCE ||
        destination_length > HIA_MAX_DESTINATION || padding > 1 || variant > 2)
        return HIA_BAD_SHAPE;
    quotient = source_length / 3;
    remainder = source_length % 3;
    required = 4 * quotient;
    if (remainder != 0)
        required += padding ? 4 : remainder + 1;
    if (required > HIA_MAX_SOURCE || destination_length < required)
        return HIA_BAD_SHAPE;

    base64_v1_original_entries = 1;
    return (u64)(s64)base64_encode(source, (int)source_length,
                                  (char *)destination, (bool)padding,
                                  (enum base64_variant)variant);
}

__attribute__((visibility("default")))
u64 reference_linux_base64_decode_v1(const u8 *source, u64 source_length,
                                     u8 *destination, u64 destination_length,
                                     u64 padding, u64 variant)
{
    u64 quotient, remainder, required;

    base64_v1_original_entries = 0;
    if (source_length > HIA_MAX_SOURCE ||
        destination_length > HIA_MAX_DESTINATION || padding > 1 || variant > 2)
        return HIA_BAD_SHAPE;
    quotient = source_length / 4;
    remainder = source_length % 4;
    required = 3 * quotient;
    if (!padding && remainder >= 2)
        required += remainder - 1;
    if (destination_length < required)
        return HIA_BAD_SHAPE;

    base64_v1_original_entries = 1;
    return (u64)(s64)base64_decode((const char *)source, (int)source_length,
                                  destination, (bool)padding,
                                  (enum base64_variant)variant);
}

/* Per-call actual original-entry marker; the upper word is fixed zero, not WARN. */
__attribute__((visibility("default")))
u64 reference_linux_base64_observations_v1(void)
{
    return (u64)base64_v1_original_entries;
}
