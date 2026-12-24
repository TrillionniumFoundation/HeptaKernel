# Copied IOC period and margin arithmetic

Standalone ordinary LP64 machine-code candidate for the numerical results
of pinned Linux `ioc_refresh_period_us` and `ioc_refresh_margins` on
copied fields. There is no actual IOC, timer, rate setting, scheduling,
lock, queue or device state change. The C fixture runs the unchanged
extracted functions on a local scalar-only projection; the
lockdep assertion is bound to a no-op, not claimed as verified.

ABI: 40 bytes little-endian, zero-extended u32 read ppm/read latency/write
ppm/write latency and u64 copied rate. The 40-byte output is period,
slack, and three signed margin bit patterns represented as u64. Invalid
shape or ppm/latency width returns adapter -22 without writing. Arbitrary
copied u32 values are tested to preserve original arithmetic, not treated
as legal live configuration.

The original picks the read target on equal latency, calculates unsigned
ppm subtraction and u32 period product with wrap before clamping the
period to 1000..1000000, then computes slack and margin values in the
original order. The original u64 margin multiplication wraps before the
s64 field assignment; this LP64 fixture compares raw bit patterns. No
actual time is consulted.

The three static direct PLT32 relocations target the exact independently
qualified ordinary `native_linux_div64_u64_scalar_v1(u64,u64)->u64
effects(trap)` from PR #442 commit
`295ae1c1adec44decc355b1ed949c70a980ae798` blob
`cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61`. External source and
object identities are hash-pinned, and all divisors are fixed nonzero.
No duplicate implementation is copied. The C oracle uses the exact
source constants, typed max/clamp value macros and original functions;
host compile-time-only type/lock assertions are fixture bindings.

    python tests/test_linux_blk_ioperiod_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --provider /path/to/linux_math64_div_scalar_v1.hepta --build /path/to/build

Original C O0/O2/UBSan, independent arithmetic, two cold real native
objects and opposite link order agree. Five compiled semantic mutants,
wrong same-symbol provider, missing provider, typed mismatch and
shape/domain no-write refusals are retained. This is not an operating
timer, real rate configuration, or production Linux acceptance.
