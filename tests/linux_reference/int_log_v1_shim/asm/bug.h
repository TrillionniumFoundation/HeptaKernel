/* SPDX-License-Identifier: LGPL-2.1-or-later */
#ifndef HEPTAKERNEL_INT_LOG_V1_BUG_H
#define HEPTAKERNEL_INT_LOG_V1_BUG_H
static volatile unsigned int heptakernel_int_log_v1_warning_count;
static inline int heptakernel_int_log_v1_warn_on(int condition)
{
    unsigned int requested = condition != 0;
    heptakernel_int_log_v1_warning_count += requested;
    return (int)requested;
}
#define WARN_ON(condition) heptakernel_int_log_v1_warn_on(!!(condition))
#endif
