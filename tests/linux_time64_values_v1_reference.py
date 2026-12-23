"""Independent integer/byte specification for the pinned Linux time64 values.

This module never imports the HIA author, HIA source, compiler, or native code.
Python integers express signed arithmetic; fields carry exact u64 bit patterns.
"""
from __future__ import annotations

NSEC_PER_SEC = 1_000_000_000
S64_MIN = -(1 << 63)
S64_MAX = (1 << 63) - 1
U64_MAX = (1 << 64) - 1
KTIME_SEC_MAX = S64_MAX // NSEC_PER_SEC
KTIME_SEC_MIN = -((-S64_MIN) // NSEC_PER_SEC)
TIME_UPTIME_SEC_MAX = 30 * 365 * 24 * 3600
TIME_SETTOD_SEC_MAX = KTIME_SEC_MAX - TIME_UPTIME_SEC_MAX
EINVAL = (-22) & U64_MAX

NS_TO_TS = "native_linux_ns_to_timespec64_v1"
TS_TO_NS = "native_linux_timespec64_to_ns_v1"
VALIDATE = "native_linux_timespec64_validate_v1"
COMPARE = "native_linux_timespec64_compare_v1"
ADD_SAFE = "native_linux_timespec64_add_safe_v1"
EXPORTS = (NS_TO_TS, TS_TO_NS, VALIDATE, COMPARE, ADD_SAFE)


def word(value: int) -> int:
    if not S64_MIN <= value <= U64_MAX:
        raise ValueError("outside the represented 64-bit domain")
    return value & U64_MAX


def signed(value: int) -> int:
    if not 0 <= value <= U64_MAX:
        raise ValueError("not a u64 word")
    return value if value <= S64_MAX else value - (1 << 64)


def pair(seconds: int, nanoseconds: int) -> bytes:
    return word(seconds).to_bytes(8, "little") + word(nanoseconds).to_bytes(8, "little")


def unpack_pair(value: bytes | bytearray) -> tuple[int, int]:
    if len(value) != 16:
        raise ValueError("timespec64 requires exactly 16 bytes")
    return (
        int.from_bytes(value[:8], "little", signed=True),
        int.from_bytes(value[8:], "little", signed=True),
    )


def _normal_nanoseconds(nanoseconds: int) -> bool:
    return 0 <= nanoseconds < NSEC_PER_SEC


def _write_word(output: bytearray, value: int) -> None:
    output[:] = word(value).to_bytes(8, "little")


def evaluate(entry: str, *args) -> int:
    """Apply the ordinary supplied-value contract and return the exact u64.

    Mutable output is written after all checks. Inputs are read-only; physical
    disjointness of output is a HIA call precondition, not proved by this model.
    """
    if entry == NS_TO_TS:
        nanoseconds, output = args
        if len(output) != 16:
            return EINVAL
        quotient, remainder = divmod(signed(nanoseconds), NSEC_PER_SEC)
        output[:] = pair(quotient, remainder)
        return 0

    if entry == TS_TO_NS:
        value, output = args
        if len(value) != 16 or len(output) != 8:
            return EINVAL
        seconds, nanoseconds = unpack_pair(value)
        if not _normal_nanoseconds(nanoseconds):
            return EINVAL
        if seconds >= KTIME_SEC_MAX:
            result = S64_MAX
        elif seconds <= KTIME_SEC_MIN:
            result = S64_MIN
        else:
            result = seconds * NSEC_PER_SEC + nanoseconds
        _write_word(output, result)
        return 0

    if entry == VALIDATE:
        value, mode = args
        if len(value) != 16 or mode not in (0, 1, 2):
            return EINVAL
        seconds, nanoseconds = unpack_pair(value)
        valid = seconds >= 0 and _normal_nanoseconds(nanoseconds)
        if mode == 1:
            valid = valid and seconds < KTIME_SEC_MAX
        elif mode == 2:
            valid = valid and seconds < TIME_SETTOD_SEC_MAX
        return int(valid)

    if entry == COMPARE:
        left, right, output = args
        if len(left) != 16 or len(right) != 16 or len(output) != 8:
            return EINVAL
        lsec, lnsec = unpack_pair(left)
        rsec, rnsec = unpack_pair(right)
        if not _normal_nanoseconds(lnsec) or not _normal_nanoseconds(rnsec):
            return EINVAL
        if lsec != rsec:
            result = -1 if lsec < rsec else 1
        else:
            result = lnsec - rnsec
        _write_word(output, result)
        return 0

    if entry == ADD_SAFE:
        left, right, output = args
        if len(left) != 16 or len(right) != 16 or len(output) != 16:
            return EINVAL
        lsec, lnsec = unpack_pair(left)
        rsec, rnsec = unpack_pair(right)
        if (lsec < 0 or rsec < 0 or not _normal_nanoseconds(lnsec)
                or not _normal_nanoseconds(rnsec)):
            return EINVAL
        # Independent whole-duration integer arithmetic, not a u64 carry path.
        total = lsec * NSEC_PER_SEC + lnsec + rsec * NSEC_PER_SEC + rnsec
        seconds, nanoseconds = divmod(total, NSEC_PER_SEC)
        if seconds > S64_MAX:
            seconds, nanoseconds = S64_MAX, 0
        output[:] = pair(seconds, nanoseconds)
        return 0

    raise ValueError("unknown time64 export: " + entry)
