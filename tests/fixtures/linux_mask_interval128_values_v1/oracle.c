// SPDX-License-Identifier: GPL-2.0-only
#include <stdint.h>
#include <stdbool.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64;
_Static_assert(sizeof(unsigned long)==8,"LP64 original");
#include "../linux_mask_interval_values_v1/force.inc"
#include "../linux_mask_interval_values_v1/compile_assert.inc"
#include "../linux_mask_interval_values_v1/build_bug.inc"
#include "../linux_mask_interval_values_v1/constexpr.inc"
#include "../linux_mask_interval_values_v1/signed.inc"
#include "../linux_mask_interval_values_v1/const_true.inc"
#include "../linux_mask_interval_values_v1/type_max.inc"
#include "../linux_mask_interval_values_v1/uapi_const.inc"
#include "../linux_mask_interval_values_v1/uapi_ull.inc"
#include "../linux_mask_interval_values_v1/vdso_ull.inc"
#include "../linux_mask_interval_values_v1/bit_ull.inc"
#include "../linux_mask_interval_values_v1/bits_width.inc"
#include "../linux_mask_interval_values_v1/genmask.inc"
typedef __uint128_t u128;
#ifndef CONTROL
uint64_t original(uint64_t mode,int h,int l){u128 x=GENMASK_U128(h,l);return mode==0?(u64)x:(u64)(x>>64);}
#else
uint64_t test(void){return (uint64_t)(CONTROL);}
#endif
