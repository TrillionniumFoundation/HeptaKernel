/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef HEPTAKERNEL_INT_LOG_V1_INT_LOG_H
#define HEPTAKERNEL_INT_LOG_V1_INT_LOG_H
#include <linux/types.h>
extern unsigned int intlog2(u32 value) __attribute__((visibility("hidden")));
extern unsigned int intlog10(u32 value) __attribute__((visibility("hidden")));
#endif
