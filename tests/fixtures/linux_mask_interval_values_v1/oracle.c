// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdbool.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
_Static_assert(sizeof(unsigned long)==8,"LP64 original");
#include "force.inc"
#include "compile_assert.inc"
#include "build_bug.inc"
#include "constexpr.inc"
#include "signed.inc"
#include "const_true.inc"
#include "type_max.inc"
#include "uapi_const.inc"
#include "uapi_ull.inc"
#include "vdso_ull.inc"
#include "bit_ull.inc"
#include "bits_width.inc"
#include "genmask.inc"
#ifndef CONTROL
uint64_t original(uint64_t width,int h,int l){switch(width){case 8:return GENMASK_U8(h,l);case 16:return GENMASK_U16(h,l);case 32:return GENMASK_U32(h,l);case 64:return GENMASK_U64(h,l);default:return 0;}}
uint64_t single(uint64_t width,int bit){switch(width){case 8:return BIT_U8(bit);case 16:return BIT_U16(bit);case 32:return BIT_U32(bit);case 64:return BIT_U64(bit);default:return 0;}}
uint64_t original_long(int h,int l){return GENMASK(h,l);}
uint64_t original_ull(int h,int l){return GENMASK_ULL(h,l);}
#else
uint64_t test(void){return CONTROL;}
#endif
