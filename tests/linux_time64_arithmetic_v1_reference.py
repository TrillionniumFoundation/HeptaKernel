"""Independent signed-integer/byte model, without HIA or compiler dependencies."""
from __future__ import annotations

NSEC_PER_SEC = 1_000_000_000
S64_MIN = -(1 << 63)
S64_MAX = (1 << 63) - 1
U64_MAX = (1 << 64) - 1
EINVAL = (-22) & U64_MAX
EOVERFLOW = (-75) & U64_MAX
NORMALIZE = "native_linux_set_normalized_timespec64_v1"
ADD = "native_linux_timespec64_add_v1"
SUB = "native_linux_timespec64_sub_v1"
EXPORTS = (NORMALIZE, ADD, SUB)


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
    return (int.from_bytes(value[:8], "little", signed=True),
            int.from_bytes(value[8:], "little", signed=True))


def _fits(value: int) -> bool:
    return S64_MIN <= value <= S64_MAX


def evaluate(entry: str, *args) -> int:
    """Apply checked arithmetic, retaining every buffer on either errno.

    Both fields of either input admit the full signed64 range. Intermediate
    field sums/differences must fit before normalization, even if a later
    cancellation could rescue a wider integer result. This is an explicit
    adapter, not an assertion about Linux's unchecked-overflow behavior.
    """
    if entry == NORMALIZE:
        seconds_raw, nanoseconds_raw, output = args
        if len(output) != 16:
            return EINVAL
        seconds, nanoseconds = signed(seconds_raw), signed(nanoseconds_raw)
    elif entry in (ADD, SUB):
        left, right, output = args
        if len(left) != 16 or len(right) != 16 or len(output) != 16:
            return EINVAL
        left_seconds, left_nanoseconds = unpack_pair(left)
        right_seconds, right_nanoseconds = unpack_pair(right)
        if entry == ADD:
            seconds = left_seconds + right_seconds
            nanoseconds = left_nanoseconds + right_nanoseconds
        else:
            seconds = left_seconds - right_seconds
            nanoseconds = left_nanoseconds - right_nanoseconds
        if not _fits(seconds) or not _fits(nanoseconds):
            return EOVERFLOW
    else:
        raise ValueError("unknown time64 arithmetic export: " + entry)
    normalized_seconds, normalized_nanoseconds = divmod(
        seconds * NSEC_PER_SEC + nanoseconds, NSEC_PER_SEC)
    if not _fits(normalized_seconds):
        return EOVERFLOW
    output[:] = pair(normalized_seconds, normalized_nanoseconds)
    return 0
