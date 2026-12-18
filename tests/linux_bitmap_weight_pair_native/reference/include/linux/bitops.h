/* Declaration-only compatibility header; the generic hweight bodies and macros remain original. */
#ifndef BITMAP_WEIGHT_REFERENCE_BITOPS_H
#define BITMAP_WEIGHT_REFERENCE_BITOPS_H
#include <asm/types.h>
unsigned int __sw_hweight8(unsigned int);
unsigned int __sw_hweight16(unsigned int);
unsigned int __sw_hweight32(unsigned int);
unsigned long __sw_hweight64(__u64);
#include <asm-generic/bitops/hweight.h>
#endif
