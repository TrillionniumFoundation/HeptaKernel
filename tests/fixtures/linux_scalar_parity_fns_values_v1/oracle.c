// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
_Static_assert(sizeof(unsigned long)==8,"LP64");
#define BITS_PER_LONG 64
typedef uint8_t u8;
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#include "generic_ffs.inc"
#include "ffs_alias.inc"
#include "parity.inc"
#include "fns.inc"
uint64_t parity_value(uint64_t v){return parity8((u8)v);}
uint64_t fns_value(uint64_t w,uint64_t n){return fns(w,(unsigned)n);}
