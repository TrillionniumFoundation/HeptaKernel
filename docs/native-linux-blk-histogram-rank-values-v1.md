# Isolated synthetic eight-bin histogram count/rank arithmetic

Only the original mathematical fragments are extracted: the
original eight-bin constant, wrapped unsigned32 bucket sum, zero
sum branch, wrapped rank multiplication and rounding-addition,
then the original prefix rank comparison/subtraction. The original
scheduler routine, its time/threshold gate, resets, tracing,
state/control and caller behavior are expressly not included.
The isolated view accepts exactly eight supplied u32 counts and a
u32 mathematical percentile in 0..100, with exactly three u32
output fields. Zero sum (including wrapped zero) returns a
mathematical empty marker (-1 bit pattern), zero rank, and zero
sample count. No time-based readiness condition is asserted.

The independent model uses arbitrary-width prefix sums and explicit
u32 wrapping for count and rounded rank. A nonempty histogram can
have rank zero after original unsigned arithmetic, and this is
preserved rather than repaired. The three outputs are copied
sample sum, initial rank and selected bucket; inputs remain untouched.
The view uses two exact #438 canonical unaligned LE32 accessor
symbols through six actual PLT32 relocations; two cold ELF sets link
in opposite order.

30,645 synthetic original C O0/O2/UBSan, independent model and both
native links agree. The corpus covers all eight selected buckets,
11,404 sum wraps, 202 wrapped-empty cases, 12,030 product wraps,
1,306 rounding-addition wraps and 1,582 nonempty rank-zero cases.
35 shape and four percentile-domain no-write refusals per native,
a real missing provider link, two compiled wrong same-symbol
providers, four caller arithmetic mutations and typed mismatch
are checked. Three exact original Git-tree path/blob identities
are verified. The C fixture evaluates only the explicit arithmetic
fragments with local supplied arrays and never calls the actual
original scheduler routine.

    python tests/test_linux_blk_histogram_rank_values_v1_native.py --compiler /path/compiler --original /path/upstream --linux-git /path/pinned-linux-repository --build /path/build --provider /path/linux_unaligned_fixed_v1.hepta

No real timings, sampling, reset, scheduler control, device access
or production integration.
