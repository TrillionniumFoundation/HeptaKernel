#!/usr/bin/env python3
"""Independent wide-integer LP64 Linux jiffies-to-units projection.

No HIA, author, interpreter, generated constants or machine interface is imported.
Linux 7595a62d uses unsigned-long multiplication and addition before division,
then returns unsigned int for milliseconds/microseconds. Nanoseconds widens
that already narrowed microsecond result before multiplying by one thousand.
"""
from math import gcd

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
INVALID = (1 << 64) - 22
MIN_HZ = 12
LIMIT_HZ = 12288
MSECS = "native_linux_jiffies_to_msecs_hz_v1"
USECS = "native_linux_jiffies_to_usecs_hz_v1"
NSECS = "native_linux_jiffies_to_nsecs_hz_v1"
EXPORTS = (MSECS, USECS, NSECS)


def reference(function, raw_ticks, raw_hz, output_length=8):
    if type(function) is not str or function not in EXPORTS:
        raise ValueError("one declared public conversion")
    if (type(raw_ticks) is not int or type(raw_hz) is not int or
            not 0 <= raw_ticks <= MASK or not 0 <= raw_hz <= MASK):
        raise ValueError("complete unsigned 64-bit Python carriers")
    if type(output_length) is not int or output_length < 0:
        raise ValueError("nonnegative exact Python output length")
    hz = raw_hz % (1 << 32)
    if output_length != 8 or not MIN_HZ <= hz < LIMIT_HZ:
        return INVALID, None
    unit = 1000 if function == MSECS else 1000000
    common = gcd(unit, hz)
    numerator, denominator = unit // common, hz // common
    product = (raw_ticks * numerator) % (1 << 64)
    dividend = (product + denominator - 1) % (1 << 64) if function == MSECS else product
    quotient, _ = divmod(dividend, denominator)
    narrowed = quotient % (1 << 32)
    value = narrowed * 1000 if function == NSECS else narrowed
    return 0, value


def expected_bytes(function, raw_ticks, raw_hz, output_length=8):
    status, value = reference(function, raw_ticks, raw_hz, output_length)
    return status, None if value is None else value.to_bytes(8, "little")
