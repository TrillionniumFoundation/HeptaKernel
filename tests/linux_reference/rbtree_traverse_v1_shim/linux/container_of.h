/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTA_RB_HOST_CONTAINER_OF_H
#define HEPTA_RB_HOST_CONTAINER_OF_H
#include <linux/compiler.h>
#include <linux/stddef.h>
#define container_of(ptr,type,member) ((type *)((char *)(ptr)-__builtin_offsetof(type,member)))
#endif
