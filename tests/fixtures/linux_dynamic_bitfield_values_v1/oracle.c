// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
_Static_assert(sizeof(unsigned long)==8,"LP64");
typedef uint64_t u64;
typedef uint32_t u32;
#define BITS_PER_LONG 64
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#include "generic_ffs.inc"
#include "ffs_alias.inc"
#include "ffs64.inc"
#include "bits_per_type.inc"
#include "field_prep.inc"
#include "field_get.inc"
uint64_t prep_value(u64 mask,u64 value){return __field_prep(mask,value);}
uint64_t get_value(u64 mask,u64 word){return __field_get(mask,word);}
