"""Independent integer model of the pinned LP64 Linux mktime64 expression."""
from __future__ import annotations

U32_MODULUS = 1 << 32
U32_MAX = U32_MODULUS - 1
U64_MODULUS = 1 << 64
U64_MAX = U64_MODULUS - 1
S32_MAX = (1 << 31) - 1
S64_MAX = (1 << 63) - 1
S64_MIN = -(1 << 63)
MKTIME64 = "native_linux_mktime64_v1"
EXPORTS = (MKTIME64,)
MIN_RESULT_BOUND = -719499 * 86400
MAX_RESULT_BOUND = (((2 * U32_MAX - 719499) * 24 + U32_MAX) * 60 + U32_MAX) * 60 + U32_MAX


def low32(value: int) -> int:
    if type(value) is not int or not 0 <= value <= U64_MAX:
        raise ValueError("expected a complete unsigned 64-bit argument word")
    return value % U32_MODULUS


def signed32(value: int) -> int:
    if type(value) is not int or not 0 <= value <= U32_MAX:
        raise ValueError("expected an unsigned 32-bit word")
    return value if value <= S32_MAX else value - U32_MODULUS


def signed(value: int) -> int:
    if type(value) is not int or not 0 <= value <= U64_MAX:
        raise ValueError("expected an unsigned 64-bit result word")
    return value if value <= S64_MAX else value - U64_MODULUS


def clone_args(args):
    return tuple(value for value in args)


def evaluate(entry: str, *args: int) -> int:
    if entry != MKTIME64:
        raise ValueError("unknown calendar64 export: " + str(entry))
    if len(args) != 6:
        raise ValueError("mktime64 takes six complete u64 argument words")
    year, month, day, hour, minute, second = map(low32, args)
    month = (month - 2) % U32_MODULUS
    if signed32(month) <= 0:
        month = (month + 12) % U32_MODULUS
        year = (year - 1) % U32_MODULUS
    month_days = ((367 * month) % U32_MODULUS) // 12
    calendar_days = sum((year // 4, -(year // 100), year // 400, month_days, day)) % U32_MODULUS
    year_days = (365 * year) % U32_MODULUS
    result = ((calendar_days + year_days - 719499) * 24 + hour) * 3600 + minute * 60 + second
    if not MIN_RESULT_BOUND <= result <= MAX_RESULT_BOUND < S64_MAX:
        raise ArithmeticError("the LP64 expression escaped its proved signed64 bounds")
    return result % U64_MODULUS
