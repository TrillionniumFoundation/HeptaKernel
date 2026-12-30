/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HIA_BASE64_V1_ENV_KERNEL_H
#define HIA_BASE64_V1_ENV_KERNEL_H
/* Branch likelihood only; each condition is evaluated once. No tracing configuration. */
#define likely(condition) __builtin_expect(!!(condition), 1)
#define unlikely(condition) __builtin_expect(!!(condition), 0)
#endif
