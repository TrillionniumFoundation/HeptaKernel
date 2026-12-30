/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Bounded host observation wrapper; the fixed Linux TU below is unchanged. */
#if !defined(__GNUC__) || defined(__clang__)
#error "This fixture requires the locked GNU C host profile"
#endif
#if defined(MODULE) || defined(__DISABLE_EXPORTS) || defined(CONFIG_64BIT)
#error "Fixture build-environment macros must not be supplied externally"
#endif
#define MODULE 1
#define __DISABLE_EXPORTS 1
#define CONFIG_64BIT 1

#include <linux/types.h>
#include <linux/compiler.h>
#include "glob_v1_locked/lib/glob.c"

_Static_assert(__CHAR_BIT__ == 8, "8-bit bytes required");
_Static_assert(sizeof(bool) == 1, "Linux bool width differs");
_Static_assert(sizeof(unsigned short) == 2, "16-bit short required");
_Static_assert(sizeof(unsigned int) == 4, "32-bit int required");
_Static_assert(sizeof(unsigned long) == 8, "LP64 long required");
_Static_assert(sizeof(void *) == 8, "64-bit pointer required");
_Static_assert(sizeof(size_t) == 8, "64-bit Linux size_t required");
_Static_assert(sizeof(__u8) == 1 && sizeof(__u16) == 2 &&
               sizeof(__u32) == 4 && sizeof(__u64) == 8,
               "Fixed Linux unsigned widths differ");
_Static_assert(((__u64)-1) > 0, "Unsigned u64 required");

#define GLOB_MAX_VIEW ((__u64)9223372036854775807ULL)
#define GLOB_BAD ((__u64)18446744073709551360ULL)
#define GLOB_NO_CHECKPOINT ((__u64)18446744073709551615ULL)

/* Only this private observation state is written, never either caller root. */
static volatile __u32 glob_original_entries;

/*
 * Volatile applies only to admission reads, ensuring their ordered byte
 * observations cannot be hoisted into a branch that did not require them.
 * No volatile qualifier or instrumentation is added to the original TU.
 */
static bool glob_required_byte(const unsigned char *root, __u64 length,
                               __u64 index, unsigned char *value)
{
        if (index >= length)
                return false;
        *value = ((const volatile unsigned char *)root)[(size_t)index];
        return true;
}

/*
 * This walk returns admission only, not the match result. Each true exit
 * means the original would terminate without requiring an unavailable byte,
 * whether its eventual bool is true or false. No NUL prescan is performed.
 */
static bool glob_original_trajectory_is_resident(
        const unsigned char *pattern, __u64 pattern_length,
        const unsigned char *string, __u64 string_length)
{
        __u64 p = 0, s = 0;
        __u64 back_p = GLOB_NO_CHECKPOINT, back_s = 0;
        for (;;) {
                unsigned char c, d;
                if (!glob_required_byte(string, string_length, s, &c))
                        return false;
                if (!glob_required_byte(pattern, pattern_length, p, &d))
                        return false;
                p++;
                s++;
                switch (d) {
                case '?':
                        if (c == 0)
                                return true;
                        break;
                case '*': {
                        unsigned char next;
                        if (!glob_required_byte(pattern, pattern_length, p, &next))
                                return false;
                        if (next == 0)
                                return true;
                        back_p = p;
                        back_s = --s;
                        break;
                }
                case '[': {
                        unsigned char inverted_byte, a;
                        bool matched = false, inverted;
                        __u64 position;
                        if (c == 0)
                                return true;
                        if (!glob_required_byte(pattern, pattern_length, p,
                                                &inverted_byte))
                                return false;
                        inverted = inverted_byte == '!';
                        position = p + (inverted ? 1 : 0);
                        if (!glob_required_byte(pattern, pattern_length,
                                                position, &a))
                                return false;
                        position++;
                        do {
                                unsigned char b = a, peek;
                                if (a == 0)
                                        goto admission_literal;
                                if (!glob_required_byte(pattern, pattern_length,
                                                        position, &peek))
                                        return false;
                                if (peek == '-') {
                                        unsigned char endpoint;
                                        if (!glob_required_byte(pattern, pattern_length,
                                                                position + 1, &endpoint))
                                                return false;
                                        if (endpoint != ']') {
                                                if (!glob_required_byte(pattern, pattern_length,
                                                                        position + 1, &b))
                                                        return false;
                                                if (b == 0)
                                                        goto admission_literal;
                                                position += 2;
                                        }
                                }
                                if (a <= c && c <= b)
                                        matched = true;
                                if (!glob_required_byte(pattern, pattern_length,
                                                        position, &a))
                                        return false;
                                position++;
                        } while (a != ']');
                        if (matched == inverted)
                                goto admission_backtrack;
                        p = position;
                        break;
                }
                case '\\':
                        if (!glob_required_byte(pattern, pattern_length, p, &d))
                                return false;
                        p++;
                        fallthrough;
                default:
admission_literal:
                        if (c == d) {
                                if (d == 0)
                                        return true;
                                break;
                        }
admission_backtrack:
                        if (c == 0 || back_p == GLOB_NO_CHECKPOINT)
                                return true;
                        p = back_p;
                        s = ++back_s;
                        break;
                }
        }
}

__attribute__((visibility("default")))
__u64 reference_linux_glob_match_v1(
        const unsigned char *pattern, __u64 pattern_length,
        const unsigned char *string, __u64 string_length)
{
        bool actual;
        glob_original_entries = 0;
        if (pattern_length > GLOB_MAX_VIEW || string_length > GLOB_MAX_VIEW)
                return GLOB_BAD;
        if (!glob_original_trajectory_is_resident(
                    pattern, pattern_length, string, string_length))
                return GLOB_BAD;
        glob_original_entries++;
        actual = glob_match((const char *)pattern, (const char *)string);
        return (__u64)actual;
}

__attribute__((visibility("default")))
__u64 reference_linux_glob_observations_v1(void)
{
        return (__u64)glob_original_entries;
}
