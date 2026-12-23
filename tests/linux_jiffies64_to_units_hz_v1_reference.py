# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer oracle for the two pinned Linux jiffies64 conversions.

The model uses Python's standard-library gcd.  It does not import an HIA
author, parser, interpreter, or native runner.  The explicit reduction
modulo 2**64 models unsigned multiplication before Linux's division.
"""
from __future__ import annotations
from math import gcd

U64_MASK = (1 << 64) - 1
U32_MASK = (1 << 32) - 1
EINVAL = (1 << 64) - 22
NSECS = "native_linux_jiffies64_to_nsecs_hz_v1"
MSECS = "native_linux_jiffies64_to_msecs_hz_v1"
EXPORTS = (NSECS, MSECS)
UNITS = {NSECS: 1_000_000_000, MSECS: 1_000}


def reference(function: str, raw_ticks: int, raw_hz: int,
              output_length: int = 8):
    """Return (raw status, full u64 value or None), without changing inputs.

    Python values outside the word/length interface raise Python errors,
    not native errno. Within that interface, shape precedes HZ admission.
    """
    if function not in UNITS:
        raise ValueError("unknown public conversion")
    if type(raw_ticks) is not int or type(raw_hz) is not int:
        raise TypeError("raw arguments must be integers")
    if not 0 <= raw_ticks <= U64_MASK or not 0 <= raw_hz <= U64_MASK:
        raise ValueError("raw arguments must be complete u64 words")
    if type(output_length) is not int:
        raise TypeError("output length must be an integer")
    if output_length < 0:
        raise ValueError("a buffer length cannot be negative")
    if output_length != 8:
        return EINVAL, None
    hz = raw_hz & U32_MASK
    if not 12 <= hz < 12_288:
        return EINVAL, None
    unit = UNITS[function]
    common = gcd(unit, hz)
    numerator = unit // common
    denominator = hz // common
    wrapped_product = (raw_ticks * numerator) & U64_MASK
    return 0, wrapped_product // denominator


def expected_bytes(function: str, raw_ticks: int, raw_hz: int,
                   output_length: int = 8):
    status, value = reference(function, raw_ticks, raw_hz, output_length)
    return status, None if value is None else value.to_bytes(8, "little")
