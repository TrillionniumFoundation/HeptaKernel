/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef HEPTAKERNEL_SWAB_REFERENCE_COMPILER_H
#define HEPTAKERNEL_SWAB_REFERENCE_COMPILER_H
/* Spelling adapters for the original GNU inline-assembly header under C11. */
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((__const__))
#endif
#ifndef asm
#define asm __asm__
#endif
#endif
