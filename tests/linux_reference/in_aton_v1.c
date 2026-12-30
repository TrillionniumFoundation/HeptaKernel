/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Bounded admission and ordinary call observations for the unchanged Linux function. */
#include "in_aton_v1_shim/linux/types.h"

#define CONFIG_ARCH_USE_BUILTIN_BSWAP 1
#include "in_aton_v1_regions/compiler-bswap-config.h"
#ifndef __HAVE_BUILTIN_BSWAP32__
#error "The retained Linux configuration block must select the original builtin branch"
#endif
#include "in_aton_v1_regions/swab32.h"
#include "in_aton_v1_regions/cpu-to-be32.h"
#include "in_aton_v1_regions/triple-htonl.h"
#include "in_aton_v1_regions/htonl.h"

#pragma GCC visibility push(hidden)
#include "in_aton_v1_regions/in-aton-declaration.h"
#include "in_aton_v1_regions/in-aton.c"
#pragma GCC visibility pop

#define HIA_BAD_SHAPE 18446744073709551360ULL
#define HIA_MAX_VIEW 9223372036854775807ULL
static volatile __u32 in_aton_v1_original_entries;

/*
 * This loop decides only whether every byte needed by the original four-group
 * scan is resident. It does no numeric conversion and publishes no result.
 * A NUL admits all remaining groups; the fourth separator needs no following byte.
 */
static int in_aton_v1_required_bytes_resident(const unsigned char *source,
                                             __u64 source_length)
{
    __u64 position = 0;
    unsigned int group;

    for (group = 0; group < 4; group++) {
        for (;;) {
            unsigned char byte;

            if (position >= source_length)
                return 0;
            byte = source[position];
            if (byte == 0)
                return 1;
            position++;
            if (byte == '.' || byte == '\n')
                break;
        }
    }
    return 1;
}

__attribute__((visibility("default")))
__u64 reference_linux_in_aton_v1(const unsigned char *source,
                                __u64 source_length)
{
    in_aton_v1_original_entries = 0;
    if (source_length > HIA_MAX_VIEW)
        return HIA_BAD_SHAPE;
    if (!in_aton_v1_required_bytes_resident(source, source_length))
        return HIA_BAD_SHAPE;

    in_aton_v1_original_entries = 1;
    return (__u64)in_aton((const char *)source);
}

/* This is a per-call entry observation. There is no WARN counter. */
__attribute__((visibility("default")))
__u64 reference_linux_in_aton_observations_v1(void)
{
    return (__u64)in_aton_v1_original_entries;
}
