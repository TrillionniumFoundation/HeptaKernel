# Explicit copied statistical count arithmetic

This candidate extracts only the final missed-count ratio expression
and total-count expression from the pinned original. No original
counter collection, per-CPU state access, sampling, timer, waiting,
rate, or control logic is included. The C oracle constructs copied
u32 arrays solely from input arguments and evaluates the exact source
expressions, supporting constant, round-up macro and division helper.

The original ratio denominator is a wrapping u32 sum. A zero sum,
including a wrapped zero, returns zero without calling division.
Otherwise the original rounded-up u64 division is performed, with the
result narrowed exactly to u32. It is not silently capped at a million
because the original denominator may wrap. Total count similarly
retains unsigned32 sum wrapping. An independent Python model uses
divmod and exact arbitrary-width sum.

Two exact ordinary relocatable objects (including canonical #442
div64 provider) have one actual PLT32 relocation and reproduce identical
objects across cold builds, then link in opposite order. Original C
O0/O2/UBSan, Python and both native links agree on 33,409 ratio rows
and 16,081 total-count rows. 12,767 denominator wraps, 862 wrapped-zero
bypasses, 2,635 narrowed quotient wraps, 30,085 noninteger round-ups
and 15,409 total-count wraps are retained. A real missing-provider
link refusal, compiled wrong-provider arithmetic with zero/total
bypass, two caller mutations and typed mismatch refusal are checked.

    python tests/test_linux_blk_ioc_count_values_v1_native.py --compiler /path/compiler --original /path/upstream --build /path/build --provider /path/linux_math64_div_scalar_v1.hepta

No actual counters, data collection, control or production integration.
