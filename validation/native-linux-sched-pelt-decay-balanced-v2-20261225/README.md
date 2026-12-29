# Anonymous fixed coefficient numerical selector — balanced dispatch

Only a historical supplied u64 numerical value and u64 numerical
parameter, no actual scheduler, clock, load or state. The exact
32 original public coefficients and entire outer scalar computation,
including cutoff2016, remainder/period, wrapping multiplication and
shift, remain byte-identical. The previous HIA implementation used a
linear equality dispatch to select a table value. The independent
alternative admits only indices <=31 (other values return the same
original impossible zero), then partitions each interval at its
midpoint, yielding the identical constant after five comparisons.
For dispatch correctness the successive integer half-intervals
partition exactly 0..31; no original numeric-domain validation is
removed. The guard is not an actual invalid private-index test.

Both exact old and new independent double-cold native links pass the
unchanged strict decoder **before any actual invocation**. Raw peak
3744/engineering15352 old, 3728/15304 new. No imports or final
relocations. All 30,395 original scalar rows match the historical
transcript; 60,790 new native and 30,395 old native calls, 91,185
actual original C O0/O2/UBSan rows. The five separately strict-checked
compiled mutants detect the original arithmetic and wrong dispatch.
Four old/new 16KiB actual guarded host images each retain 4KiB caller
reserve and pass 56 calls, including all 32 indices and full-range
boundaries, and two stack guard faults.

Complete fixed original 30,395-row same-caller actual cost:
16 fresh ABBA/BAAB processes, 2,431,600 checked calls including first
passes. Hot paired median old 45.39 vs new 26.46 ns/call, about 1.72x
faster (41.7% lower); original C 3.12 vs new 26.71 ns/call remains
about 8.55x slower. First pass fresh process not physical cache flush.
Only the isolated numerical alternative is qualified, no production
or deployment promotion.
