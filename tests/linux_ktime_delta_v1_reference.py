"""Independent integer model for Linux's selected wrapping ktime delta target.

No HIA parsing, compiler imports, signed machine instructions or clock reads are
used. The wide signed subtraction and one interval correction are deliberately
different from the supplied-word HIA subtraction and unsigned division loops.
"""
from __future__ import annotations

WIDTH = 64
MODULUS = 1 << WIDTH
HALF = 1 << (WIDTH - 1)
MASK = MODULUS - 1
S64_MIN = -HALF
S64_MAX = HALF - 1
EXPORTS = ("native_linux_ktime_us_delta_v1", "native_linux_ktime_ms_delta_v1")
DIVISORS = dict(zip(EXPORTS, (1000, 1000000)))


def word(value: int) -> int:
    if type(value) is not int or not 0 <= value < MODULUS:
        raise ValueError(("raw u64 required", value))
    return value


def signed(value: int) -> int:
    value = word(value)
    return value if value < HALF else value - MODULUS


def wrapped_difference(later: int, earlier: int) -> int:
    difference = signed(later) - signed(earlier)
    if difference > S64_MAX:
        difference -= MODULUS
    elif difference < S64_MIN:
        difference += MODULUS
    assert S64_MIN <= difference <= S64_MAX
    return difference


def truncate(value: int, divisor: int) -> int:
    if type(value) is not int or type(divisor) is not int or divisor <= 0:
        raise ValueError("integer numerator and positive integer divisor required")
    magnitude = abs(value) // divisor
    return -magnitude if value < 0 else magnitude


def expected(entry: str, later: int, earlier: int) -> int:
    if entry not in DIVISORS:
        raise ValueError(("unknown export", entry))
    result = truncate(wrapped_difference(later, earlier), DIVISORS[entry])
    return result % MODULUS


def facts(entry: str, later: int, earlier: int) -> dict:
    if entry not in DIVISORS:
        raise ValueError(("unknown export", entry))
    left, right = signed(later), signed(earlier)
    wide = left - right
    target = wrapped_difference(later, earlier)
    divisor = DIVISORS[entry]
    quotient = truncate(target, divisor)
    return {"later_signed": left, "earlier_signed": right,
            "wide_difference": wide, "wrapped_difference": target,
            "wrap_direction": "subtract_modulus" if wide > S64_MAX else
                              "add_modulus" if wide < S64_MIN else "none",
            "divisor": divisor, "signed_quotient": quotient,
            "raw_quotient": quotient % MODULUS,
            "remainder": target - quotient * divisor}
