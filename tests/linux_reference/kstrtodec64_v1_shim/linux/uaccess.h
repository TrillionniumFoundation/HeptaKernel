/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_DEC64_UACCESS_H
#define HEPTAKERNEL_DEC64_UACCESS_H
#include <linux/types.h>
#include <linux/minmax.h>
/* Compile-only stub for uncalled original _from_user entry points.
 * It never dereferences either address and reports the entire range uncopied.
 * No _from_user entry is exported or included in this adapter's claim.
 */
static inline unsigned long copy_from_user(void *destination,const void *source,unsigned long count)
{
    (void)destination;
    (void)source;
    return count;
}
#endif
