/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Ordinary, serial, disjoint-view observation wrapper.
 *
 * Three complete Linux translation units and two exact vsprintf function
 * regions are included once. Other hidden original functions are link-time
 * garbage-collected, not stubbed or executed. Plain char is explicitly
 * unsigned, and all value/cursor transport uses bytewise little-endian access.
 */
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/ctype.h>
#include <linux/overflow.h>

_Static_assert((char)-1 == 255, "-funsigned-char is required");
_Static_assert((int)0xffffffffU == -1, "GCC low32 signed conversion required");
_Static_assert((int)0x80000000U == (-2147483647 - 1), "Two's-complement int32 required");
_Static_assert((int)0x100000001ULL == 1, "Wide unsigned-to-int low32 conversion");
_Static_assert((int)0xffffffffffffffffULL == -1, "Wide unsigned-to-int low32 conversion");
_Static_assert((long)-1 < 0 && sizeof(long) == sizeof(void *), "Signed LP64 long");

#include "cmdline_scalar_v1_locked/lib/ctype.c"
#include "cmdline_scalar_v1_locked/lib/kstrtox.c"
#include "original_regions/simple_strntoull.inc"
#include "original_regions/simple_strtoull.inc"
#include "cmdline_scalar_v1_locked/lib/cmdline.c"

#define HIA_BAD_SHAPE 18446744073709551360ULL
#define PUBLIC __attribute__((visibility("default")))
static u64 original_entries;

static void store_le64(u8 *out, u64 value)
{
    unsigned int i;
    for (i = 0; i < 8; ++i)
        out[i] = (u8)(value >> (8 * i));
}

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

static bool captured_terminator(const u8 *captured, u64 length, u64 *end)
{
    u64 i;
    for (i = 0; i < length; ++i) {
        if (!captured[i]) {
            *end = i;
            return true;
        }
    }
    return false;
}

PUBLIC u64 reference_linux_memparse_v1(const u8 *captured, u64 input_length,
                                     u8 *output, u64 output_length)
{
    u64 nul;
    char *cursor;
    unsigned long long value;
    original_entries = 0;
    if (input_length < 1 || input_length > 4096 || output_length != 16)
        return HIA_BAD_SHAPE;
    if (!captured_terminator(captured, input_length, &nul))
        return HIA_BAD_SHAPE;
    original_entries = 1;
    value = memparse((const char *)captured, &cursor);
    store_le64(output, value);
    store_le64(output + 8, (u64)(cursor - (const char *)captured));
    return 0;
}

PUBLIC u64 reference_linux_get_option_v1(const u8 *captured, u64 input_length,
                                       u64 want_value, u8 *output, u64 output_length)
{
    u64 nul;
    char *cursor;
    int value = 0;
    int result;
    original_entries = 0;
    if (input_length < 1 || input_length > 4096 || output_length != 16 ||
        (want_value != 0 && want_value != 1))
        return HIA_BAD_SHAPE;
    if (!captured_terminator(captured, input_length, &nul))
        return HIA_BAD_SHAPE;
    /*
     * An aligned local int is initialized from the caller's existing bits.
     * Nonempty no-digit calls still publish the original's write of zero.
     * No return-code-success filter is applied to that publication.
     */
    if (want_value)
        value = (int)load_le32(output + 8);
    cursor = (char *)captured;
    original_entries = 1;
    result = get_option(&cursor, want_value ? &value : NULL);
    store_le64(output, (u64)(cursor - (const char *)captured));
    if (want_value)
        store_le32(output + 8, (u32)value);
    return (u64)(unsigned int)result;
}

PUBLIC u64 reference_linux_cmdline_scalar_observations_v1(void)
{
    /* No WARN counter exists. The upper word is the fixed value zero. */
    return original_entries;
}
