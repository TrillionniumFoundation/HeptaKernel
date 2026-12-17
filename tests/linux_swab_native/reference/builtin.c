/* SPDX-License-Identifier: GPL-2.0-only */
#undef __HAVE_BUILTIN_BSWAP32__
#undef __HAVE_BUILTIN_BSWAP64__
#undef __SWAB_64_THRU_32__
#define __HAVE_BUILTIN_BSWAP32__ 1
#define __HAVE_BUILTIN_BSWAP64__ 1
#include "original/uapi-linux-swab.h"
__u32 reference_swab32_builtin(__u32 x) { return __swab32(x); }
__u64 reference_swab64_builtin(__u64 x) { return __swab64(x); }
