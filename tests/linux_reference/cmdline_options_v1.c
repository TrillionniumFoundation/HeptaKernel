/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Ordinary serial get_options reference adapter.
 *
 * Three complete fixed Linux translation units and four complete byte-exact
 * vsprintf function regions are included once. All original algorithms remain
 * unchanged. The only public entry points are the adapter and its observation
 * getter. Other hidden function sections must be discarded by the fixed link.
 *
 * Complete int slots are transported through an aligned local array. Every
 * slot is initialized from caller bytes and copied back after every admitted
 * call, including uncounted writes and syntax/range stops. This observes final
 * caller-visible roots, not equality of individual stores with the HIA.
 */
#if !defined(__GNUC__) || defined(__clang__)
#error "The locked ordinary reference profile requires GCC"
#endif

#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/overflow.h>

_Static_assert((char)-1 == 255, "-funsigned-char is required");
_Static_assert((int)0xffffffffU == -1, "GCC low32 signed conversion required");
_Static_assert((int)0x80000000U == (-2147483647 - 1), "Two's-complement int32");
_Static_assert((int)0x100000001ULL == 1, "Wide unsigned-to-int low32 conversion");
_Static_assert((int)0xffffffffffffffffULL == -1, "Wide unsigned-to-int low32 conversion");
_Static_assert((long)0xffffffffffffffffUL == -1L, "GCC unsigned-to-long conversion");
_Static_assert((long)-1 < 0 && sizeof(long) == sizeof(void *), "Signed LP64 long");

#include "cmdline_options_v1_locked/lib/ctype.c"
#include "cmdline_options_v1_locked/lib/kstrtox.c"
#include "original_regions/simple_strntoull.inc"
#include "original_regions/simple_strtoull.inc"
#include "original_regions/simple_strtoul.inc"
#include "original_regions/simple_strtol.inc"
#include "cmdline_options_v1_locked/lib/cmdline.c"

#define HIA_BAD_SHAPE 18446744073709551360ULL
#define PUBLIC __attribute__((visibility("default")))
static volatile u32 original_entries;

static u32 load_le32(const u8 *in)
{
    return (u32)in[0] | ((u32)in[1] << 8) |
           ((u32)in[2] << 16) | ((u32)in[3] << 24);
}

static void store_le32(u8 *out, u32 value)
{
    unsigned int i;
    for (i = 0; i < 4; ++i)
        out[i] = (u8)(value >> (8 * i));
}

static bool captured_terminator(const u8 *captured, u64 length)
{
    u64 i;
    for (i = 0; i < length; ++i) {
        if (!captured[i])
            return true;
    }
    return false;
}

PUBLIC u64 reference_linux_get_options_v1(const u8 *captured, u64 input_length,
                                         u64 raw_nints, u8 *output, u64 output_length)
{
    int values[1024];
    int nints;
    bool quick;
    u64 slots, i;
    char *cursor;

    original_entries = 0;
    if (input_length > 4096 || output_length < 4 || output_length > 4096)
        return HIA_BAD_SHAPE;
    nints = (int)(u32)raw_nints;
    slots = output_length / 4;
    if (nints > 0 && (u64)nints > slots)
        return HIA_BAD_SHAPE;

    quick = nints < 0 || nints == 1;
    if (!quick) {
        if (input_length == 0 || !captured_terminator(captured, input_length))
            return HIA_BAD_SHAPE;
    }

    /* Initialize every complete visible slot, not only the declared capacity. */
    for (i = 0; i < slots; ++i)
        values[i] = (int)load_le32(output + 4 * i);

    original_entries++;
    cursor = get_options((const char *)captured, nints, values);

    /* Publish all actual final int values, regardless of the reported count. */
    for (i = 0; i < slots; ++i)
        store_le32(output + 4 * i, (u32)values[i]);

    /*
     * The original quick path returns its input pointer without reading it.
     * Return the known offset without subtracting possibly empty-view pointers.
     */
    if (quick)
        return 0;
    return (u64)(cursor - (const char *)captured);
}

PUBLIC u64 reference_linux_cmdline_options_observations_v1(void)
{
    /* Low32: actual original entry count. High32: fixed zero; no WARN counter. */
    return (u64)original_entries;
}
