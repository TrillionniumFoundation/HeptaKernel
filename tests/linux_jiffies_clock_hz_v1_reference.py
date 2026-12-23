#!/usr/bin/env python3
"""Independent Linux LP64 jiffies/timespec/clock_t supplied-value projection.

The C definitions are fixed to Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
The selected x86_64 LP64 target has USER_HZ=100. Unsigned-long products are
reduced modulo 2**64 at their original C sequence points. clock_t is signed
long; its stored carrier is the complete two's-complement 64-bit representation.
The separately pinned GNU integer conversion documentation supplies that
implementation choice. No HIA, author, typed interpreter or machine is imported.
"""
MOD64 = 1 << 64
MASK = MOD64 - 1
U32 = (1 << 32) - 1
INVALID = MOD64 - 22
NSEC_PER_SEC = 1000000000
USER_HZ = 100
MIN_HZ = 12
LIMIT_HZ = 12288
TIMESPEC = "native_linux_jiffies_to_timespec64_hz_v1"
CLOCK = "native_linux_jiffies_to_clock_t_hz_v1"
REVERSE = "native_linux_clock_t_to_jiffies_hz_v1"
CLOCK64 = "native_linux_jiffies_64_to_clock_t_hz_v1"
EXPORTS = (TIMESPEC, CLOCK, REVERSE, CLOCK64)
OUTPUT_BYTES = {TIMESPEC: 16, CLOCK: 8, REVERSE: 8, CLOCK64: 8}


def tick_nsec(hz):
    if type(hz) is not int or not MIN_HZ <= hz < LIMIT_HZ:
        raise ValueError("admitted HZ")
    return (NSEC_PER_SEC + hz // 2) // hz


def reverse_threshold(hz):
    if type(hz) is not int or not MIN_HZ <= hz < LIMIT_HZ:
        raise ValueError("admitted HZ")
    if hz % USER_HZ == 0:
        return MASK // (hz // USER_HZ)
    return ((MASK // hz) * USER_HZ) % MOD64


def reference(function, raw_value, raw_hz, output_length=None):
    if type(function) is not str or function not in EXPORTS:
        raise ValueError("declared public conversion")
    if (type(raw_value) is not int or type(raw_hz) is not int or
            not 0 <= raw_value <= MASK or not 0 <= raw_hz <= MASK):
        raise ValueError("complete unsigned 64-bit carriers")
    required = OUTPUT_BYTES[function]
    if output_length is None:
        output_length = required
    if type(output_length) is not int or output_length < 0:
        raise ValueError("exact nonnegative output length")
    hz = raw_hz % (1 << 32)
    if output_length != required or not MIN_HZ <= hz < LIMIT_HZ:
        return INVALID, None
    if function == REVERSE:
        if raw_value >= reverse_threshold(hz):
            return 0, (MASK,)
        if hz % USER_HZ == 0:
            return 0, ((raw_value * (hz // USER_HZ)) % MOD64,)
        return 0, (((raw_value * hz) % MOD64) // USER_HZ,)
    tick = tick_nsec(hz)
    if function == TIMESPEC:
        nanoseconds = (raw_value * tick) % MOD64
        return 0, divmod(nanoseconds, NSEC_PER_SEC)
    clock_tick = NSEC_PER_SEC // USER_HZ
    if tick % clock_tick:
        return 0, (((raw_value * tick) % MOD64) // clock_tick,)
    if hz < USER_HZ:
        if function == CLOCK:
            return 0, ((raw_value * (USER_HZ // hz)) % MOD64,)
        return 0, (((raw_value * USER_HZ) % MOD64) // hz,)
    # At HZ==USER_HZ, this preserves both the C no-op and division-by-one
    # branches. The larger-HZ exact-ratio C branches are retained as written.
    return 0, (raw_value // (hz // USER_HZ),)


def expected_bytes(function, raw_value, raw_hz, output_length=None):
    status, words = reference(function, raw_value, raw_hz, output_length)
    return status, None if words is None else b"".join(
        word.to_bytes(8, "little") for word in words)
