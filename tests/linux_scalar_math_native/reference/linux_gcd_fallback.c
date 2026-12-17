/* SPDX-License-Identifier: GPL-2.0-only */
/* Select the original fallback branch, with its expressions unchanged. */
#define CONFIG_CPU_NO_EFFICIENT_FFS 1
#define gcd reference_gcd_fallback
#include "gcd.c"
