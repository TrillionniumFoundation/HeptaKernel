"""Independent 16-bit-limb oracle for the exact Linux reciprocal_scale value.

The public raw words are exact unsigned 64-bit integers. Linux's two u32
parameters are modeled by remainder modulo 2**32. Four independent 16-bit
partial products and explicit base-65536 carries yield the result; this oracle
does not multiply the complete normalized operands or shift their product.
"""
from __future__ import annotations

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
BASE = 1 << 16
EXPORTS = ("native_linux_reciprocal_scale_v1",)


def raw_word(value):
    if type(value) is not int or not 0 <= value <= MASK64:
        raise ValueError("expected an exact unsigned 64-bit integer")
    return value


def high_product_limb16(left, right):
    if (type(left) is not int or type(right) is not int or
            not 0 <= left <= MASK32 or not 0 <= right <= MASK32):
        raise ValueError("two exact normalized unsigned 32-bit integers")
    left_high, left_low = divmod(left, BASE)
    right_high, right_low = divmod(right, BASE)
    low_product = left_low * right_low
    cross_sum = left_high * right_low + left_low * right_high + low_product // BASE
    return left_high * right_high + cross_sum // BASE


def expected(entry, left, right):
    raw_word(left)
    raw_word(right)
    if type(entry) is not str or entry not in EXPORTS:
        raise ValueError("unknown exact export")
    return high_product_limb16(left % (MASK32 + 1), right % (MASK32 + 1))
