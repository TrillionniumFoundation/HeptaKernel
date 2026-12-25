// SPDX-License-Identifier: GPL-2.0-or-later
// Only exact original scalar arithmetic excerpts, no generated table source or symbols.
#include <stdint.h>
#include <limits.h>
#include "parts.inc"
uint64_t native_linux_gfmul_supplied_v1(uint64_t a,uint64_t b){if(a>255||b>255)return UINT64_C(1)<<63;return gfmul((uint8_t)a,(uint8_t)b);}
uint64_t native_linux_gfpow_supplied_v1(uint64_t a,int64_t b){if(a>255||b<INT32_MIN||b>INT32_MAX)return UINT64_C(1)<<63;return gfpow((uint8_t)a,(int)b);}
