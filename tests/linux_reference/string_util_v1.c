/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Ordinary bounded-view references for four fixed Linux string utilities.
 * The complete original ctype table/header and five exact complete function
 * regions are unchanged. The char[4097] strim fixture keeps s - 1 inside the
 * same actual C array object even when every input byte is whitespace.
 *
 * strim's original writes occur in that private prefixed array. For nonempty
 * input the adapter publishes exactly its final terminator byte; empty input
 * publishes no byte. Other roots and all suffix bytes are retained. Final
 * root observation is not an instrumentation of intermediate C stores.
 */
#if !defined(__GNUC__) || defined(__clang__)
#error "The locked ordinary reference profile requires GCC"
#endif
#if defined(__HAVE_ARCH_STRLEN)
#error "The reference explicitly selects the locked generic strlen"
#endif

#include <linux/types.h>
#include <linux/compiler.h>
#include <linux/string.h>
#include <linux/ctype.h>

_Static_assert((char)-1 == 255, "-funsigned-char is required");
_Static_assert(sizeof(u64) == 8 && sizeof(void *) == 8, "LP64 required");

#include "string_util_v1_locked/lib/ctype.c"
#include "original_regions/strlen.inc"
#include "original_regions/skip_spaces.inc"
#include "original_regions/strim.inc"
#include "original_regions/sysfs_streq.inc"
#include "original_regions/strreplace.inc"

#define HIA_BAD_SHAPE 18446744073709551360ULL
#define HIA_NO_NUL 18446744073709551615ULL
#define PUBLIC __attribute__((visibility("default")))

static volatile u32 original_entries;

static u64 captured_first_nul(const u8 *source, u64 length)
{
    u64 i;
    for (i = 0; i < length; ++i)
        if (!source[i])
            return i;
    return HIA_NO_NUL;
}

PUBLIC u64 reference_linux_skip_spaces_v1(const u8 *source, u64 length)
{
    char *result;

    original_entries = 0;
    if (length < 1 || length > 4096)
        return HIA_BAD_SHAPE;
    if (captured_first_nul(source, length) == HIA_NO_NUL)
        return HIA_BAD_SHAPE;

    original_entries++;
    result = skip_spaces((const char *)source);
    return (u64)(result - (const char *)source);
}

PUBLIC u64 reference_linux_strim_v1(u8 *source, u64 length)
{
    char bounded[4097];
    char *argument = bounded + 1, *result;
    u64 nul, i, terminator, offset;

    original_entries = 0;
    if (length < 1 || length > 4096)
        return HIA_BAD_SHAPE;
    nul = captured_first_nul(source, length);
    if (nul == HIA_NO_NUL)
        return HIA_BAD_SHAPE;

    bounded[0] = (char)0x6d;
    for (i = 0; i <= nul; ++i)
        argument[i] = (char)source[i];

    /* The preceding byte belongs to this very same char array object. */
    original_entries++;
    result = strim(argument);

    offset = (u64)(result - argument);
    if ((u8)bounded[0] != 0x6d || offset > nul)
        return HIA_BAD_SHAPE;
    if (!nul)
        return offset;

    /* Publish the one original terminator store, including same-byte writes.
     * Never copy the complete private array back into the caller's root. */
    for (terminator = 0; terminator <= nul; ++terminator)
        if (!argument[terminator])
            break;
    if (terminator > nul)
        return HIA_BAD_SHAPE;
    source[terminator] = 0;
    return offset;
}

PUBLIC u64 reference_linux_sysfs_streq_v1(const u8 *left, u64 left_length,
                                         const u8 *right, u64 right_length)
{
    original_entries = 0;
    if (left_length < 1 || left_length > 4096 ||
        right_length < 1 || right_length > 4096)
        return HIA_BAD_SHAPE;
    if (captured_first_nul(left, left_length) == HIA_NO_NUL ||
        captured_first_nul(right, right_length) == HIA_NO_NUL)
        return HIA_BAD_SHAPE;

    original_entries++;
    return (u64)sysfs_streq((const char *)left, (const char *)right);
}

PUBLIC u64 reference_linux_strreplace_v1(u8 *source, u64 length,
                                        u64 old, u64 new)
{
    char *result;

    original_entries = 0;
    if (length < 1 || length > 4096)
        return HIA_BAD_SHAPE;
    if (captured_first_nul(source, length) == HIA_NO_NUL)
        return HIA_BAD_SHAPE;

    original_entries++;
    result = strreplace((char *)source, (char)(u8)old, (char)(u8)new);
    return (u64)(result - (char *)source);
}

PUBLIC u64 reference_linux_string_util_observations_v1(void)
{
    /* Low32: adapter-observed original invocations; high32: fixed zero.
     * This fixture has no WARN counter and makes no thread-safety claim. */
    return (u64)original_entries;
}
