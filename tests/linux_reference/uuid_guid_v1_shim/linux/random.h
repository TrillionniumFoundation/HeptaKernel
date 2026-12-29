/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_UUID_GUID_RANDOM_H
#define HEPTAKERNEL_UUID_GUID_RANDOM_H
#include <linux/types.h>
/* Complete uuid.c is included, but random generation is excluded and uncalled.
 * This compile-only dependency cannot return replacement random bytes. */
static inline void get_random_bytes(void *buffer,size_t length)
{
    (void)buffer;
    (void)length;
    __builtin_trap();
}
#endif
