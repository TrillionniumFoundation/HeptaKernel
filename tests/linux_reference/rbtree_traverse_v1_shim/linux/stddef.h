/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_RB_HOST_STDDEF_H
#define HEPTA_RB_HOST_STDDEF_H
#define NULL ((void *)0)
#define offsetof(type,member) __builtin_offsetof(type,member)
#endif
