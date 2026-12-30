/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef HEPTA_IN4_PTON_INET_H
#define HEPTA_IN4_PTON_INET_H
#include <linux/types.h>
#include <linux/compiler.h>
#pragma GCC visibility push(hidden)
extern int in4_pton(const char *src, int srclen, u8 *dst, int delim, const char **end);
#pragma GCC visibility pop
#endif
