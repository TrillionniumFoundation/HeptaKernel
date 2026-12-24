"""Independent square-comparison oracle for supplied-value integer square roots.

This oracle uses a binary search over candidate roots and Python's unbounded
integer multiplication.  It does not implement the Linux shift/subtract loop.
The public raw word is always an exact Python int, never bool or float.
"""
from __future__ import annotations

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
EXPORTS = ("native_linux_int_sqrt32_v1", "native_linux_int_sqrt64_v1")
WIDTHS = {EXPORTS[0]: 32, EXPORTS[1]: 64}


def raw_word(value):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("expected an exact unsigned 64-bit integer")
    return value


def floor_sqrt_nonnegative(value):
    if type(value) is not int or value < 0:
        raise ValueError("expected a nonnegative exact integer")
    low, high = 0, 1 << ((value.bit_length() + 1) // 2)
    while low < high:
        middle = (low + high + 1) // 2
        if middle * middle <= value:
            low = middle
        else:
            high = middle - 1
    return low


def expected(entry, value):
    raw_word(value)
    if type(entry) is not str or entry not in WIDTHS:
        raise ValueError("unknown exact export")
    normalized = value & (MASK32 if WIDTHS[entry] == 32 else MASK64)
    return floor_sqrt_nonnegative(normalized)
