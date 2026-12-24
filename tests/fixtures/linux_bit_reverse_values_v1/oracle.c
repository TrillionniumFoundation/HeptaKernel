// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdlib.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint32_t __u32;
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#include "table.inc"
#include "generic.inc"
#include "bitrev_alias.inc"
#include "swab_builtin.inc"
#include "swab_alias.inc"
#include "bitrev_macros.inc"
uint64_t const_0(uint64_t x) {return __constant_bitrev8(x);}
uint64_t const_1(uint64_t x) {return __constant_bitrev16(x);}
uint64_t const_2(uint64_t x) {return __constant_bitrev32(x);}
uint64_t const_3(uint64_t x) {return __constant_bitrev8x4(x);}
uint64_t generic_0(uint64_t x) {return __bitrev8(x);}
uint64_t generic_1(uint64_t x) {return __bitrev16(x);}
uint64_t generic_2(uint64_t x) {return __bitrev32(x);}
uint64_t generic_3(uint64_t x) {return __bitrev8x4(x);}
uint64_t public_0(uint64_t x) {return bitrev8(x);}
uint64_t public_1(uint64_t x) {return bitrev16(x);}
uint64_t public_2(uint64_t x) {return bitrev32(x);}
uint64_t public_3(uint64_t x) {return bitrev8x4(x);}
#ifdef UB_CONTROL
int main(int argc,char **argv){if(argc!=3)return 2;unsigned mode=(unsigned)strtoul(argv[1],0,0);uint64_t x=strtoull(argv[2],0,0);volatile uint64_t y=mode==2?generic_2(x):generic_3(x);return y?0:3;}
#endif
