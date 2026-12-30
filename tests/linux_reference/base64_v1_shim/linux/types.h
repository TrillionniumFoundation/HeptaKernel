/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HIA_BASE64_V1_ENV_TYPES_H
#define HIA_BASE64_V1_ENV_TYPES_H

#if !defined(__GNUC__) || defined(__clang__) || defined(__INTEL_COMPILER) || defined(__INTEL_LLVM_COMPILER)
#error "This reference requires the documented GNU GCC C implementation"
#endif
#ifdef __ASSEMBLY__
#error "This reference is a C translation unit"
#endif
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ < 201112L
#error "GNU C11 or later is required"
#endif

#include "../../base64_v1_locked/include/asm-generic/int-ll64.h"
#include "../../base64_v1_regions/linux-bool.h"

_Static_assert(__CHAR_BIT__ == 8, "Eight-bit bytes required");
_Static_assert(sizeof(s8) == 1 && sizeof(u8) == 1, "Original eight-bit aliases required");
_Static_assert(sizeof(s16) == 2 && sizeof(u16) == 2, "Original sixteen-bit aliases required");
_Static_assert(sizeof(s32) == 4 && sizeof(u32) == 4, "Original thirty-two-bit aliases required");
_Static_assert(sizeof(s64) == 8 && sizeof(u64) == 8, "Original sixty-four-bit aliases required");
_Static_assert(sizeof(int) == 4 && __INT_MAX__ == 2147483647, "Thirty-two-bit int required");
_Static_assert(sizeof(long) == 8 && sizeof(void *) == 8, "LP64 pointer and long required");
_Static_assert(sizeof(bool) == 1, "Original _Bool alias required");
_Static_assert((s8)-1 < 0 && (u8)255 == 255, "Original signed and unsigned byte domains");
_Static_assert((s32)~(u32)0 == -1 && (s64)~(u64)0 == -1,
               "GCC two's-complement conversion profile required");
_Static_assert((-1 >> 1) == -1, "GCC sign-extending signed right shift required");
_Static_assert((char)255 < 0, "This reference configuration fixes signed plain char");

#endif
