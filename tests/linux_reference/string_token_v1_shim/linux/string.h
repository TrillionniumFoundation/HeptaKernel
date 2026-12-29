/* SPDX-License-Identifier: GPL-2.0-only */
/* Four exact declaration lines from the retained complete Linux header. */
#ifndef HEPTA_STRING_TOKEN_STRING_H
#define HEPTA_STRING_TOKEN_STRING_H
#include <linux/types.h>
#include <linux/compiler.h>
#pragma GCC visibility push(hidden)
extern char * strchr(const char *,int);
extern char * strnchrnul(const char *, size_t, int);
extern char * strpbrk(const char *,const char *);
extern char * strsep(char **,const char *);
#pragma GCC visibility pop
#endif
