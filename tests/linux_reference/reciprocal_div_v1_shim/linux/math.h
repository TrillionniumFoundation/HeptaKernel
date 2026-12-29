/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_RECIPROCAL_MATH_H
#define HEPTAKERNEL_RECIPROCAL_MATH_H
/* These fixed call sites pass one u64 lvalue and a positive u32 divisor. */
#define do_div(numerator, divisor) ({ \
    __auto_type hepta_numerator = &(numerator); \
    u32 hepta_divisor = (divisor); \
    u32 hepta_remainder = (u32)(*hepta_numerator % hepta_divisor); \
    *hepta_numerator = *hepta_numerator / hepta_divisor; \
    hepta_remainder; \
})
#endif
