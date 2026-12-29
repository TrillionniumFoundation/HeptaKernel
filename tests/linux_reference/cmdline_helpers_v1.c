/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Ordinary resident-view reference for parse_option_str and next_arg.
 * Three unchanged original C files and seven complete exact function regions
 * are included once. Generic strlen/strncmp are selected explicitly.
 *
 * next_arg receives the actual writable caller argument root. Its pointer
 * results are converted to offsets only after the unchanged original returns.
 * The result root is then written bytewise; bytes after its first 16 are kept.
 * Observation is the final complete roots, not a C per-store instrumentation.
 */
#if !defined(__GNUC__) || defined(__clang__)
#error "The locked ordinary reference profile requires GCC"
#endif
#if defined(__HAVE_ARCH_STRLEN) || defined(__HAVE_ARCH_STRNCMP)
#error "This reference explicitly selects the locked generic string functions"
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
_Static_assert((int)0xffffffffffffffffULL == -1, "Wide unsigned-to-int conversion");
_Static_assert((long)0xffffffffffffffffUL == -1L, "GCC unsigned-to-long conversion");
_Static_assert((long)-1 < 0 && sizeof(long) == sizeof(void *), "Signed LP64 long");

#include "cmdline_helpers_v1_locked/lib/ctype.c"
#include "cmdline_helpers_v1_locked/lib/kstrtox.c"
#include "original_regions/simple_strntoull.inc"
#include "original_regions/simple_strtoull.inc"
#include "original_regions/simple_strtoul.inc"
#include "original_regions/simple_strtol.inc"
#include "original_regions/strlen.inc"
#include "original_regions/strncmp.inc"
#include "original_regions/skip_spaces.inc"
#include "cmdline_helpers_v1_locked/lib/cmdline.c"

#define HIA_BAD_SHAPE 18446744073709551360ULL
#define HIA_ABSENT_VALUE 18446744073709551615ULL
#define PUBLIC __attribute__((visibility("default")))

static volatile u32 original_entries;

static bool captured_terminator(const u8 *input, u64 length)
{
    u64 i;
    for (i = 0; i < length; ++i) {
        if (!input[i])
            return true;
    }
    return false;
}

static void store_le64(u8 *output, u64 value)
{
    unsigned int i;
    for (i = 0; i < 8; ++i)
        output[i] = (u8)(value >> (8 * i));
}

PUBLIC u64 reference_linux_parse_option_str_v1(const u8 *captured, u64 captured_length,
                                              const u8 *option, u64 option_length)
{
    original_entries = 0;
    if (captured_length < 1 || captured_length > 4096 ||
        option_length < 1 || option_length > 4096)
        return HIA_BAD_SHAPE;
    /* Both views are admitted even when captured begins with NUL. */
    if (!captured_terminator(captured, captured_length) ||
        !captured_terminator(option, option_length))
        return HIA_BAD_SHAPE;

    original_entries++;
    return (u64)parse_option_str((const char *)captured, (const char *)option);
}

PUBLIC u64 reference_linux_next_arg_v1(u8 *arguments, u64 arguments_length,
                                      u8 *result, u64 result_length)
{
    char *parameter = NULL, *value = NULL, *next;
    u64 parameter_offset, value_offset, next_offset;

    original_entries = 0;
    if (arguments_length < 1 || arguments_length > 4096 ||
        result_length < 16 || result_length > 4096)
        return HIA_BAD_SHAPE;
    if (!captured_terminator(arguments, arguments_length))
        return HIA_BAD_SHAPE;

    /* No input copy or replacement root: all original in-place writes survive. */
    original_entries++;
    next = next_arg((char *)arguments, &parameter, &value);

    /* Admission and the original bounded algorithm keep these in one array. */
    parameter_offset = (u64)(parameter - (char *)arguments);
    value_offset = value ? (u64)(value - (char *)arguments) : HIA_ABSENT_VALUE;
    next_offset = (u64)(next - (char *)arguments);

    /* Publish after the original. Neither result data nor its tail is read. */
    store_le64(result, parameter_offset);
    store_le64(result + 8, value_offset);
    return next_offset;
}

PUBLIC u64 reference_linux_cmdline_helpers_observations_v1(void)
{
    /* Low32: adapter-observed original invocations; high32: fixed zero.
     * No WARN counter or kernel WARN operation exists in this fixture. */
    return (u64)original_entries;
}
