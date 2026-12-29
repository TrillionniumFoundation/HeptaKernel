/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_CMDLINE_HELPERS_UACCESS_H
#define HEPTA_CMDLINE_HELPERS_UACCESS_H
#include <linux/types.h>
/* Declaration only, used by discarded unrelated original *_from_user code.
 * No usercopy transport or replacement implementation exists in this fixture. */
extern unsigned long copy_from_user(void *to, const void __user *from, unsigned long count);
#endif
