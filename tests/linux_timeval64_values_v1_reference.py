"""Independent unbounded-integer model of Linux old-timeval64 values."""
from __future__ import annotations

U64_MAX = (1 << 64) - 1
S64_MIN = -(1 << 63)
S64_MAX = (1 << 63) - 1
NSEC_PER_SEC = 1000000000
NSEC_PER_USEC = 1000
USEC_PER_SEC = 1000000
EINVAL = (-22) & U64_MAX
NS_TO_TIMEVAL = "native_linux_ns_to_kernel_old_timeval_v1"
EXPORTS = (NS_TO_TIMEVAL,)


def word(value: int) -> int:
    if not S64_MIN <= value <= U64_MAX:
        raise ValueError("outside the represented 64-bit domain")
    return value & U64_MAX


def signed(value: int) -> int:
    if not 0 <= value <= U64_MAX:
        raise ValueError("not a u64 word")
    return value if value <= S64_MAX else value - (1 << 64)


def pair(seconds: int, microseconds: int) -> bytes:
    return word(seconds).to_bytes(8, "little") + word(microseconds).to_bytes(8, "little")


def unpack_pair(value: bytes | bytearray) -> tuple[int, int]:
    if len(value) != 16:
        raise ValueError("x86-64 old timeval requires exactly 16 bytes")
    return (int.from_bytes(value[:8], "little", signed=True),
            int.from_bytes(value[8:], "little", signed=True))


def evaluate(entry: str, *args) -> int:
    """Quantize the whole signed duration, then split it into seconds/useconds."""
    if entry != NS_TO_TIMEVAL:
        raise ValueError("unknown timeval64 export: " + entry)
    raw, output = args
    if len(output) != 16:
        return EINVAL
    total_microseconds = signed(raw) // NSEC_PER_USEC
    seconds, microseconds = divmod(total_microseconds, USEC_PER_SEC)
    output[:] = pair(seconds, microseconds)
    return 0
