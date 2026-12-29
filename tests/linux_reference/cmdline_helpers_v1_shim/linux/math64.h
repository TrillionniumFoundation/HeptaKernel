/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_CMDLINE_HELPERS_MATH64_H
#define HEPTA_CMDLINE_HELPERS_MATH64_H
#include <linux/types.h>
/* Exact prototype from fixed include/linux/math.h, retained in host-lock.
 * Only unrelated decimal converters refer to it; those hidden sections must
 * be discarded. This fixture supplies no int_pow implementation. */
u64 int_pow(u64 base, unsigned int exp);
#endif
