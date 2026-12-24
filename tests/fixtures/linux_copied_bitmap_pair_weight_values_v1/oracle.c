// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
_Static_assert(sizeof(unsigned long)==8,"LP64");
typedef uint64_t __u64;
#define BITS_PER_LONG 64
#define EXPORT_SYMBOL(x)
#include "software.inc"
#include "arch.inc"
#include "constant.inc"
#include "hweight_long.inc"
#include "last_mask.inc"
#include "macro.inc"
#include "and.inc"
#include "andnot.inc"
uint64_t and_value(uint64_t a,uint64_t b,uint64_t c,uint64_t d,unsigned bits) {
    unsigned long left[2]={a,b},right[2]={c,d};
    return __bitmap_weight_and(left,right,bits);
}
uint64_t andnot_value(uint64_t a,uint64_t b,uint64_t c,uint64_t d,unsigned bits) {
    unsigned long left[2]={a,b},right[2]={c,d};
    return __bitmap_weight_andnot(left,right,bits);
}
