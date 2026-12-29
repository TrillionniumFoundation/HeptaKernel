/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_STRING_UTIL_STRING_H
#define HEPTA_STRING_UTIL_STRING_H
#include <linux/types.h>
#include <linux/compiler.h>
/* Function signatures from the complete fixed include/linux/string.h.
 * On this explicit LP64 host profile __kernel_size_t and size_t have the
 * same unsigned 64-bit size carrier; the generic function uses size_t. */
extern char * __must_check skip_spaces(const char *);
extern char *strim(char *);
extern size_t strlen(const char *);
char *strreplace(char *str, char old, char new);
extern bool sysfs_streq(const char *s1, const char *s2);
#endif
