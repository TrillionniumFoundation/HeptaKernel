/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_UUID_GUID_KERNEL_H
#define HEPTAKERNEL_UUID_GUID_KERNEL_H
#include <linux/types.h>
#include <linux/compiler.h>
static inline int is_power_of_2(unsigned long value)
{
    return value!=0 && (value&(value-1))==0;
}
/* Formatting is not a selected path. An accidental call fails closed. */
static inline int snprintf(char *buffer,size_t length,const char *format,...)
{
    (void)buffer;
    (void)length;
    (void)format;
    __builtin_trap();
}
#endif
