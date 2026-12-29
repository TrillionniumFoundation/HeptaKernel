/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_RECIPROCAL_BITOPS_H
#define HEPTAKERNEL_RECIPROCAL_BITOPS_H
static inline int fls(unsigned int value)
{
    return value ? 32 - __builtin_clz(value) : 0;
}
#endif
