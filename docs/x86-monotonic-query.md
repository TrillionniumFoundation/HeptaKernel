# Monotonic time conversion for x86-64

The HIA entry `native_x86_monotonic_query_v1` converts an accumulated count
since the monotonic epoch to a pair of signed 64-bit words. It accepts an
x86-64 syscall number (228 or 229), a clock ID whose low 32 bits are 1,
an unsigned tick count, a constant integer frequency from 2 Hz through
1 GHz, and a checked output view. The caller supplies the accumulated count,
including all elapsed counter periods. A bare decrementing PIT sample
cannot supply that count.

For time queries, divide the count into whole seconds and remaining
ticks before scaling. The product of whole seconds and frequency cannot
exceed the original count. The remaining ticks are strictly less than
the frequency, so multiplying them by a billion fits in 64 bits. Divide
this product by the frequency to obtain normalized nanoseconds. The
unsigned long division runs exactly 64 rounds per quotient. Even the
lowest admitted frequency fits the maximum whole seconds into a signed
64-bit word.

For a resolution query the nominal tick spacing rounds up to the next
whole nanosecond. A zero-length view represents a null destination and
is accepted for resolution only. The complete output must be exactly
16 bytes. Errors leave the supplied range unchanged. Dispatchers must
route other clocks to their own implementations.

Run `python3 -ISB tests/test_x86_monotonic_query_v1.py --compiler "$DISJOINT"`
on a high-resolution x86-64 Linux host. The test pins the emitted object,
compares 9,792 conversion and argument cases against arbitrary-precision
arithmetic and checks 1,031 raw Linux calls. The 1,024 live time samples
exercise conversion of an externally supplied nanosecond count. Clock
acquisition, guest dispatch, NTP and suspend accounting remain separate.
