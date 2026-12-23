#!/usr/bin/env python3
"""Independent LP64 Linux milliseconds/microseconds-to-jiffies projection.

Fixed Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Both exported C inputs
are unsigned int; this supplied-value interface receives raw u64 carriers and
normalizes their low 32 bits. HZ is likewise a supplied low-u32 profile.
No HIA, author, interpreter, generated header or machine interface is imported.

The fixed-point expression is evaluated exactly. It is not replaced with
ideal ceil(units * HZ / unit). The L suffix on the original unit constants
makes the special branches signed-long arithmetic under the selected LP64
target; their admitted positive results fit in signed long.
"""
from math import gcd

MOD64 = 1 << 64
MASK = MOD64 - 1
U32 = (1 << 32) - 1
INVALID = MOD64 - 22
MAX_JIFFY_OFFSET = (1 << 62) - 2
MIN_HZ = 12
LIMIT_HZ = 12288
MSECS = "native_linux_msecs_to_jiffies_hz_v1"
USECS = "native_linux_usecs_to_jiffies_hz_v1"
EXPORTS = (MSECS, USECS)


def fixed_point_constants(hz, unit):
    """Derive the exact timeconst.bc MUL32/ADJ32/SHR32 with wide integers.

    ceil(2**s * hz / unit) >= 2**31 iff
    2**s > floor(((2**31 - 1) * unit) / hz). The bit length therefore gives
    the first shift selected by fmuls without reproducing its search loop.
    The adjustment identity avoids the wide product used by the BC source.
    """
    if type(hz) is not int or not MIN_HZ <= hz < LIMIT_HZ:
        raise ValueError("admitted integer HZ")
    if type(unit) is not int or unit not in (1000, 1000000):
        raise ValueError("milliseconds or microseconds per second")
    shift = (((1 << 31) - 1) * unit // hz).bit_length()
    scale = 1 << shift
    multiplier = (scale * hz + unit - 1) // unit
    reduced_denominator = unit // gcd(hz, unit)
    adjustment = scale - (scale + reduced_denominator - 1) // reduced_denominator
    return multiplier, adjustment, shift


def reverse_threshold(function, hz):
    """The actual LP64 jiffies_to_{m,u}secs(MAX_JIFFY_OFFSET), narrowed to u32.

    The milliseconds helper rounds after wrapped unsigned-long multiplication;
    the microseconds helper floors. This is the original reverse-function
    threshold, not an ideal unbounded conversion of the maximum jiffy value.
    """
    if type(function) is not str or function not in EXPORTS:
        raise ValueError("one declared conversion")
    if type(hz) is not int or not MIN_HZ <= hz < LIMIT_HZ:
        raise ValueError("admitted integer HZ")
    unit = 1000 if function == MSECS else 1000000
    common = gcd(unit, hz)
    numerator, denominator = unit // common, hz // common
    product = (MAX_JIFFY_OFFSET * numerator) % MOD64
    dividend = (product + denominator - 1) % MOD64 if function == MSECS else product
    return (dividend // denominator) % (1 << 32)


def reference(function, raw_units, raw_hz, output_length=8):
    if type(function) is not str or function not in EXPORTS:
        raise ValueError("one declared public conversion")
    if (type(raw_units) is not int or type(raw_hz) is not int or
            not 0 <= raw_units <= MASK or not 0 <= raw_hz <= MASK):
        raise ValueError("complete unsigned 64-bit Python carriers")
    if type(output_length) is not int or output_length < 0:
        raise ValueError("nonnegative exact Python output length")
    value, hz = raw_units % (1 << 32), raw_hz % (1 << 32)
    if output_length != 8 or not MIN_HZ <= hz < LIMIT_HZ:
        return INVALID, None

    # Both the constant inline path and __msecs_to_jiffies test (int)m < 0.
    if function == MSECS and value >= (1 << 31):
        return 0, MAX_JIFFY_OFFSET

    unit = 1000 if function == MSECS else 1000000
    # __usecs_to_jiffies always checks this threshold. The millisecond
    # private helper checks it only for a net multiplication (HZ > 1000).
    if ((function == USECS or hz > 1000) and
            value > reverse_threshold(function, hz)):
        return 0, MAX_JIFFY_OFFSET

    if unit % hz == 0:
        factor = unit // hz
        # The original 1000L/1000000L promotes value to 64-bit signed long.
        return 0, (value + factor - 1) // factor
    if function == MSECS and hz % 1000 == 0:
        # Do not narrow the multiplication to u32. The result is unsigned long.
        return 0, value * (hz // 1000)

    multiplier, adjustment, shift = fixed_point_constants(hz, unit)
    accumulator = (multiplier * value + adjustment) % MOD64
    return 0, accumulator >> shift


def expected_bytes(function, raw_units, raw_hz, output_length=8):
    status, value = reference(function, raw_units, raw_hz, output_length)
    return status, None if value is None else value.to_bytes(8, "little")
