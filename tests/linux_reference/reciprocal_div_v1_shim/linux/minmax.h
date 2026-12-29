/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_RECIPROCAL_MINMAX_H
#define HEPTAKERNEL_RECIPROCAL_MINMAX_H
#define min(left, right) ({ \
    __auto_type hepta_left = (left); __auto_type hepta_right = (right); \
    hepta_left < hepta_right ? hepta_left : hepta_right; \
})
#define max(left, right) ({ \
    __auto_type hepta_left = (left); __auto_type hepta_right = (right); \
    hepta_left > hepta_right ? hepta_left : hepta_right; \
})
#endif
