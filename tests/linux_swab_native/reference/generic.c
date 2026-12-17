/* SPDX-License-Identifier: GPL-2.0-only */
/* The original full header is unedited; only its documented branch controls
 * and new reference symbol names are selected here. */
#undef __HAVE_BUILTIN_BSWAP32__
#undef __HAVE_BUILTIN_BSWAP64__
#undef __SWAB_64_THRU_32__
#include "original/uapi-linux-swab.h"
__u32 reference_swab32_constant(__u32 x) { return ___constant_swab32(x); }
__u64 reference_swab64_constant(__u64 x) { return ___constant_swab64(x); }
__u32 reference_swab32_generic(__u32 x) { return __swab32(x); }
__u64 reference_swab64_generic(__u64 x) { return __swab64(x); }
