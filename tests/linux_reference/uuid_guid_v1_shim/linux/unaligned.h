/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_UUID_GUID_UNALIGNED_H
#define HEPTAKERNEL_UUID_GUID_UNALIGNED_H
/* Complete hexdump.c has unselected formatting paths. Never emulate their loads. */
#define get_unaligned(pointer) (__builtin_trap(), (__typeof__(*(pointer)))0)
#endif
