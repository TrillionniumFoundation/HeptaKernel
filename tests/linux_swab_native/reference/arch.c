/* SPDX-License-Identifier: GPL-2.0-only */
#undef __HAVE_BUILTIN_BSWAP32__
#undef __HAVE_BUILTIN_BSWAP64__
#undef __SWAB_64_THRU_32__
#include <linux/compiler.h>
#include "original/x86-asm-swab.h"
#include "original/uapi-linux-swab.h"
__u32 reference_swab32_arch(__u32 x) { return __swab32(x); }
__u64 reference_swab64_arch(__u64 x) { return __swab64(x); }
