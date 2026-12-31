/* SPDX-License-Identifier: GPL-2.0-only */
/* Preserve cacheline alignment of the original generated lookup tables. */
#define ____cacheline_aligned __attribute__((aligned(64)))
