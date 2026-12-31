/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only wrapper; the original header and table are compiled unchanged. */
#include "bitrev_v1_locked/lib/bitrev.c"
#define PUBLIC __attribute__((visibility("default")))
PUBLIC u64 oracle_bitrev8(u64 value) { return bitrev8(value); }
PUBLIC u64 oracle_bitrev16(u64 value) { return bitrev16(value); }
PUBLIC u64 oracle_bitrev32(u64 value) { return bitrev32(value); }
PUBLIC u64 oracle_bitrev8x4(u64 value) { return bitrev8x4(value); }
PUBLIC u64 oracle_constant_bitrev8(u64 value) { return __constant_bitrev8(value); }
PUBLIC u64 oracle_constant_bitrev16(u64 value) { return __constant_bitrev16(value); }
PUBLIC u64 oracle_constant_bitrev32(u64 value) { return __constant_bitrev32(value); }
PUBLIC u64 oracle_constant_bitrev8x4(u64 value) { return __constant_bitrev8x4(value); }
