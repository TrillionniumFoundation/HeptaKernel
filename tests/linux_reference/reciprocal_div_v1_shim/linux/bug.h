/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_RECIPROCAL_BUG_H
#define HEPTAKERNEL_RECIPROCAL_BUG_H
/* Count requests only; no kernel warning output is executed. */
#define WARN(condition, ...) ({ \
    int hepta_condition = !!(condition); \
    if (hepta_condition) ++heptakernel_reciprocal_warning_requests; \
    hepta_condition; \
})
#endif
