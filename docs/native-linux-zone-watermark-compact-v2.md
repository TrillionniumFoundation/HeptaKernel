# Native Linux watermark compact v2

The original v1 HIA and its original C/model qualification are unchanged.
This independent candidate implements the same snapshot ABI/export and
three original predicate modes. It separates header/area validation from
calculation, computes unusable pages once, precomputes eligible list mask
and the pure suitable-order result, and removes redundant call frames
and unused block parameters. The original snapshot is already fully
shape-validated and immutable, so precomputing this pure result does not
change any observable reply or cause a state write. Minimum-watermark
fallback is still restricted to fast mode and the original boost and
watermark flag conditions.

The reproducible runner tests/linux_zone_watermark_compact_v2_run.py
requires the same qualified disjoint compiler and the same three complete
pinned upstream files as v1, with a fresh external output directory.
It first runs all unchanged v1 gates, including the original eight native
mutants. Its independent four-arm replay compares 24,072 old-native calls,
24,072 compact-native calls, 23,950 exact original C calls (CMA off/on)
and the mathematical oracle, including the 122 deliberately separate
adapter refusals. Digest c4637154f96e7622fa90c2252c4e0147bfdac1768c71c15f9d28919dd5e360f3
is unchanged. All 12 protected read-only boundary cases pass.
Eight newly compiled compact-native mutants are detected against old
native, original C and model.

The [actual report](evidence/linux-zone-watermark-compact-v2-actual.json)
records strict machine-code stack observations through six successfully
compiled iterations, from the original raw 8,216 bytes down to 4,056
bytes. The independent conservative arithmetic remains exactly
3*(raw+8)+4,096: 16,288 bytes ≤16,384, with only 96 bytes of margin.
No relaxed stack condition is used. The actual native candidate also
executes all 24,072 cases in a real host pthread constrained to an
independently mapped 16KiB stack, with a 4KiB volatile caller reserve
checked byte-by-byte, two real inaccessible guard-page faults observed
in isolated child processes, and a read-only input corpus. This is
not the real kernel interrupt/caller chain; deployment remains HOLD.
There is no performance or physical allocation claim, production switch,
or new full Linux coverage assertion.
