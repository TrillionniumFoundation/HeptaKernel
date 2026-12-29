/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_RATIONAL_V1_MINMAX_H
#define HEPTAKERNEL_RATIONAL_V1_MINMAX_H
#define min(left, right) ({ __auto_type heptakernel_min_left = (left); \
    __auto_type heptakernel_min_right = (right); \
    heptakernel_min_left < heptakernel_min_right ? \
        heptakernel_min_left : heptakernel_min_right; })
#endif
