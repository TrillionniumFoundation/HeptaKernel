"""Independent full-word timespec64 predicates using signed field decoding."""
from __future__ import annotations

import struct

U64_MAX = (1 << 64) - 1
S64_MIN = -(1 << 63)
S64_MAX = (1 << 63) - 1
EINVAL = (1 << 64) - 22
EQUAL = "native_linux_timespec64_equal_v1"
IS_EPOCH = "native_linux_timespec64_is_epoch_v1"
EXPORTS = (EQUAL, IS_EPOCH)


def pair(seconds, nanoseconds):
    return bytearray(struct.pack("<QQ", seconds & U64_MAX, nanoseconds & U64_MAX))


def equal(lhs, rhs):
    if len(lhs) != 16 or len(rhs) != 16:
        return EINVAL
    return int(struct.unpack("<qq", bytes(lhs)) == struct.unpack("<qq", bytes(rhs)))


def is_epoch(value):
    if len(value) != 16:
        return EINVAL
    return int(struct.unpack("<qq", bytes(value)) == (0, 0))


def evaluate(entry, *args):
    return {EQUAL: equal, IS_EPOCH: is_epoch}[entry](*args)
