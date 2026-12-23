#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent circular-distance model for five supplied-value Linux macros.

This module does not import an HIA author or execute HIA/native code. The Python
argument checks describe the model API, not Linux errno behavior.
"""
from __future__ import annotations

BITS = 64
MODULUS = 1 << BITS
HALF = MODULUS // 2
MAX = MODULUS - 1
OPERATIONS = (
    "time_after64", "time_before64", "time_after_eq64",
    "time_before_eq64", "time_in_range64",
)
ARITIES = {name: (3 if name == "time_in_range64" else 2) for name in OPERATIONS}


def validate_word(value: int, *, bits: int = BITS) -> int:
    if type(bits) is not int or bits < 2 or bits > BITS:
        raise ValueError("model width must be an integer in [2,64]")
    if type(value) is not int or not 0 <= value < (1 << bits):
        raise ValueError("model arguments must be exact unsigned words")
    return value


def distance(origin: int, target: int, *, bits: int = BITS) -> int:
    validate_word(origin, bits=bits)
    validate_word(target, bits=bits)
    return (target - origin) % (1 << bits)


def relations(a: int, b: int, *, bits: int = BITS) -> dict[str, bool]:
    """Locate a on the circular arc beginning at b; retain antipodal overlap."""
    separation = distance(b, a, bits=bits)
    half = 1 << (bits - 1)
    return {
        "time_after64": 0 < separation <= half,
        "time_before64": half <= separation,
        "time_after_eq64": separation < half,
        "time_before_eq64": separation == 0 or separation > half,
    }


def in_range(a: int, b: int, c: int, *, bits: int = BITS) -> bool:
    """Intersection of Linux's two inclusive half-circle predicates.

    For intervals of length >= half a circle this intentionally does not mean
    the usual inclusive forward interval. No total ordering is invented.
    """
    from_start = distance(b, a, bits=bits)
    from_end = distance(c, a, bits=bits)
    half = 1 << (bits - 1)
    return from_start < half and (from_end == 0 or from_end > half)


def evaluate(operation: str, *arguments: int) -> bool:
    if operation not in ARITIES or len(arguments) != ARITIES[operation]:
        raise ValueError("unknown operation or model arity")
    for value in arguments:
        validate_word(value)
    if operation == "time_in_range64":
        return in_range(*arguments)
    return relations(*arguments)[operation]


def time_after64(a: int, b: int) -> bool:
    return evaluate("time_after64", a, b)


def time_before64(a: int, b: int) -> bool:
    return evaluate("time_before64", a, b)


def time_after_eq64(a: int, b: int) -> bool:
    return evaluate("time_after_eq64", a, b)


def time_before_eq64(a: int, b: int) -> bool:
    return evaluate("time_before_eq64", a, b)


def time_in_range64(a: int, b: int, c: int) -> bool:
    return evaluate("time_in_range64", a, b, c)
