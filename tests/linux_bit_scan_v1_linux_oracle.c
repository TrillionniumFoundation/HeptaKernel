/* SPDX-License-Identifier: GPL-2.0-only
 * External original Linux generic bitops observer. This is not linked into
 * the HIA object or any kernel image.
 */
#include <stdint.h>
#include <limits.h>
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#ifndef __attribute_const__
#define __attribute_const__ __attribute__((const))
#endif
#define BITS_PER_LONG 64
#include "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/__fls.h"
#include "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls.h"
#include "tests/linux_reference/int_sqrt_locked/include/asm-generic/bitops/fls64.h"
#include "tests/linux_reference/gcd_locked/include/asm-generic/bitops/__ffs.h"
#include "tests/linux_reference/bit_scan_locked/include/asm-generic/bitops/ffs.h"
_Static_assert(sizeof(unsigned long)*CHAR_BIT==64,"LP64 original __fls/__ffs profile");
_Static_assert(sizeof(unsigned int)*CHAR_BIT==32,"original generic_fls word width");
_Static_assert(sizeof(int)*CHAR_BIT==32,"original generic_ffs word width");

uint64_t native_linux_fls32_v1(uint64_t value)
{ return (uint64_t)generic_fls((unsigned int)value); }
uint64_t native_linux_fls64_v1(uint64_t value)
{ return (uint64_t)fls64((__u64)value); }
uint64_t native_linux_ffs32_v1(uint64_t value)
{ return (uint64_t)generic_ffs((int)(uint32_t)value); }
/* The original __fls/__ffs zero case is undefined; the checked HIA adapter
 * uses explicit EINVAL there. Never invoke original undefined behavior.
 */
uint64_t native_linux_fls64_nonzero_v1(uint64_t value)
{ return value?(uint64_t)generic___fls((unsigned long)value):(uint64_t)(int64_t)-22; }
uint64_t native_linux_ffs64_nonzero_v1(uint64_t value)
{ return value?(uint64_t)generic___ffs((unsigned long)value):(uint64_t)(int64_t)-22; }
