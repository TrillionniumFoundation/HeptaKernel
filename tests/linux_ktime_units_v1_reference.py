"""Independent integer model of the selected Linux CONFIG_64BIT ktime leaves.

This model uses Python's unbounded signed integers and positive integer
division. It neither parses nor runs HIA and does not reuse its bit divider.
"""
from __future__ import annotations

WORD_BITS = 64
MODULUS = 1 << WORD_BITS
MASK = MODULUS - 1
S64_MIN = -(1 << 63)
S64_MAX = (1 << 63) - 1
DIVISORS = {
    "native_linux_ktime_to_us_v1": 1000,
    "native_linux_ktime_to_ms_v1": 1000000,
}


def raw_word(value: int) -> int:
    if type(value) is not int or not 0 <= value <= MASK:
        raise ValueError("expected one complete raw u64 integer")
    return value


def decode(word: int) -> int:
    word = raw_word(word)
    return word if word < (1 << 63) else word - MODULUS


def encode(value: int) -> int:
    if type(value) is not int or not S64_MIN <= value <= S64_MAX:
        raise ValueError("expected a representable s64 integer")
    return value % MODULUS


def quotient_signed(value: int, divisor: int) -> int:
    if type(value) is not int or not S64_MIN <= value <= S64_MAX:
        raise ValueError("expected a representable s64 integer")
    if divisor not in (1000, 1000000) or type(divisor) is not int:
        raise ValueError("only the two locked positive divisors are supported")
    magnitude = abs(value) // divisor
    return -magnitude if value < 0 else magnitude


def expected(export: str, word: int) -> int:
    if export not in DIVISORS:
        raise ValueError("unknown leaf export")
    return encode(quotient_signed(decode(word), DIVISORS[export]))
