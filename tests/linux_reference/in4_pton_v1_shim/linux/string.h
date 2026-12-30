/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HEPTA_IN4_PTON_STRING_H
#define HEPTA_IN4_PTON_STRING_H
#include <linux/types.h>
#pragma GCC visibility push(hidden)
extern __kernel_size_t strlen(const char *);
extern void * memcpy(void *,const void *,__kernel_size_t);
#pragma GCC visibility pop
#endif
