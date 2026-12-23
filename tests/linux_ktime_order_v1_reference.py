#!/usr/bin/env python3
"""Independent signed-integer model of three pinned Linux ktime operations.

No HIA, author, compiler, source interpreter, buffer, clock or host loader imports.
Arguments are the original two u64 bit patterns. Compare -1 is return data,
represented as a sign-extended raw u64, never an errno.
"""
MODULUS = 1 << 64
SIGN = 1 << 63
MASK = MODULUS - 1
S64_MIN = -SIGN
S64_MAX = SIGN - 1

ENTRIES = (
    "native_linux_ktime_compare_v1",
    "native_linux_ktime_after_v1",
    "native_linux_ktime_before_v1",
)


def raw_u64(value):
    if type(value) is not int or not 0 <= value < MODULUS:
        raise ValueError("argument must be an exact full-width u64 integer")
    return value


def signed_value(raw):
    raw_u64(raw)
    return raw if raw < SIGN else raw - MODULUS


def encode_signed(value):
    if type(value) is not int or not S64_MIN <= value <= S64_MAX:
        raise ValueError("signed64 range")
    return value if value >= 0 else MODULUS + value


def oracle(entry, lhs, rhs):
    if entry not in ENTRIES:
        raise ValueError("unknown ktime order entry")
    left, right = signed_value(lhs), signed_value(rhs)
    # Unbounded signed Python comparison; deliberately not the HIA bias mapping.
    relation = -1 if left < right else (1 if left > right else 0)
    if entry == ENTRIES[0]:
        return MODULUS - 1 if relation < 0 else relation
    if entry == ENTRIES[1]:
        return 1 if relation > 0 else 0
    return 1 if relation < 0 else 0


def expected(entry, arguments):
    if type(arguments) not in (tuple, list) or len(arguments) != 2:
        raise ValueError("exactly two scalar arguments")
    return oracle(entry, arguments[0], arguments[1])
