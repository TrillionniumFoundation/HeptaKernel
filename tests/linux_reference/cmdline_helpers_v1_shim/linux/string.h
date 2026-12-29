/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_CMDLINE_HELPERS_STRING_H
#define HEPTA_CMDLINE_HELPERS_STRING_H
#include <linux/types.h>
#include <linux/compiler.h>
#include <linux/kstrtox.h>
/* Signatures retained from fixed include/linux/string.h. */
extern int get_option(char **str, int *pint);
extern char *get_options(const char *str, int nints, int *ints);
extern unsigned long long memparse(const char *ptr, char **retptr);
extern char *skip_spaces(const char *str);
extern size_t strlen(const char *str);
extern int strncmp(const char *left, const char *right, size_t count);
#endif
