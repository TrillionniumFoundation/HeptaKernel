/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_UUID_GUID_COMPILER_H
#define HEPTAKERNEL_UUID_GUID_COMPILER_H
#define __must_check __attribute__((warn_unused_result))
#define likely(value) __builtin_expect(!!(value),1)
#define unlikely(value) __builtin_expect(!!(value),0)
#ifndef __has_builtin
#define __has_builtin(name) 0
#endif
#endif
