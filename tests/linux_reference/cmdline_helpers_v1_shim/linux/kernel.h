/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_CMDLINE_HELPERS_KERNEL_H
#define HEPTA_CMDLINE_HELPERS_KERNEL_H
#include <linux/types.h>
#include <linux/compiler.h>
#include <linux/limits.h>
#include <linux/kstrtox.h>
/* Used only by discarded non-target *_from_user definitions. */
#define min(a, b) ((a) < (b) ? (a) : (b))
#endif
