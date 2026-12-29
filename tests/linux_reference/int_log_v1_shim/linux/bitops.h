/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef HEPTAKERNEL_INT_LOG_V1_BITOPS_H
#define HEPTAKERNEL_INT_LOG_V1_BITOPS_H
static inline int fls(unsigned int value)
{
    int position = 0;
    while (value != 0) {
        value >>= 1;
        ++position;
    }
    return position;
}
#endif
