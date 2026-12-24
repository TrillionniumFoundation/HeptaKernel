// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <limits.h>
_Static_assert(sizeof(unsigned long)==8,"LP64");
#define BITS_PER_LONG 64
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
typedef uint64_t __u64;
#include "generic_fls.inc"
#define fls(x) generic_fls(x)
#include "generic___fls.inc"
#define __fls(x) generic___fls(x)
#include "fls64.inc"
#include "fls_long.inc"
#include "roundup_fn.inc"
typedef uint32_t u32;
typedef uint64_t u64;
#include "ilog2_u32.inc"
#include "ilog2_u64.inc"
#include "ilog2_macro.inc"
#include "roundup_macro.inc"
struct file_ra_state { unsigned long size; };
#include "initial.inc"
#include "next.inc"
uint64_t initial_value(uint64_t size,uint64_t max) { return get_init_ra_size(size,max); }
uint64_t next_value(uint64_t size,uint64_t max) {
    struct file_ra_state copied={.size=size};
    return get_next_ra_size(&copied,max);
}
