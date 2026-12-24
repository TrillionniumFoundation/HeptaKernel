// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
typedef uint64_t __u64;
#define EXPORT_SYMBOL(x)
#include "software.inc"
#include "arch.inc"
#include "constant.inc"
uint64_t const_0(uint64_t x) {return __const_hweight8(x);}
uint64_t const_1(uint64_t x) {return __const_hweight16(x);}
uint64_t const_2(uint64_t x) {return __const_hweight32(x);}
uint64_t const_3(uint64_t x) {return __const_hweight64(x);}
uint64_t software_0(uint64_t x) {return __sw_hweight8(x);}
uint64_t software_1(uint64_t x) {return __sw_hweight16(x);}
uint64_t software_2(uint64_t x) {return __sw_hweight32(x);}
uint64_t software_3(uint64_t x) {return __sw_hweight64(x);}
uint64_t public_0(uint64_t x) {return hweight8(x);}
uint64_t public_1(uint64_t x) {return hweight16(x);}
uint64_t public_2(uint64_t x) {return hweight32(x);}
uint64_t public_3(uint64_t x) {return hweight64(x);}
