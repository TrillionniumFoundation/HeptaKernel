/* SPDX-License-Identifier: GPL-2.0-only */
/* Only rename symbols and select original preprocessor branches. */
#define BITS_PER_LONG 32
#define CONFIG_ARCH_HAS_FAST_MULTIPLIER 1
#define __sw_hweight8 linux_fast32_hweight8
#define __sw_hweight16 linux_fast32_hweight16
#define __sw_hweight32 linux_fast32_hweight32
#define __sw_hweight64 linux_fast32_hweight64
#include "hweight.c"
