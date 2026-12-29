/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only declarations for compiling the retained Linux bsearch.c oracle. */
#ifndef HEPTA_BSEARCH_ORACLE_TYPES_H
#define HEPTA_BSEARCH_ORACLE_TYPES_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
typedef uint32_t u32;
typedef uint64_t u64;
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
typedef void (*swap_r_func_t)(void *a, void *b, int size, const void *priv);
typedef void (*swap_func_t)(void *a, void *b, int size);
typedef int (*cmp_r_func_t)(const void *a, const void *b, const void *priv);
typedef int (*cmp_func_t)(const void *a, const void *b);
#endif
