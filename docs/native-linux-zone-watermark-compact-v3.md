# Native Linux watermark compact v3: larger stack margin

This separate candidate retains v1 and v2 unchanged, the same original
Linux source lock, 272-byte read-only ABI and three result modes. After
complete header/area validation and safe unusable arithmetic, it computes
pure functions of the same stable snapshot and selects the original
observable result; no mutable state, pointer publication or new privilege
is introduced. A fallback mark is first checked for availability, and the
selected retry is used only for the original fast-mode denied case.
Unused pure results do not become replies or change adapter error
precedence. This is not live concurrent Linux zone sampling.

The reproducible runner tests/linux_zone_watermark_compact_v3_run.py
requires the original qualified disjoint compiler and complete three
pinned upstream source files, with a new external output directory.
It independently reruns v1 and v2, then all three native images, original
C under both CMA configurations and the independent mathematical oracle:
each native arm 24,072 cases; 23,950 original C observations with 122
separate adapter refusals; unchanged digest; 12 real read-only guard
observations. The eight actual v3 native mutants are detected against
old native, v2, original C and the independent model. Original v1 and v2
mutation and actual host-stack gates rerun unchanged.

The [actual receipt](evidence/linux-zone-watermark-compact-v3-actual.json)
records raw strict stack 3,816 bytes, with unchanged conservative
3*(raw+8)+4,096 = 15,568 ≤16,384. Margin increases from v2's 96 to
816 bytes. A real separately guarded 16KiB pthread runs all 24,072 inputs,
checks all 4KiB volatile caller-reserve bytes and both actual inaccessible
guard faults, using a read-only corpus. Earlier code variants are retained
as actual observations: low-byte/nonzero helper raw 4,120 failed the
conservative bound; short-circuit alternative raw 3,976 passed with only
336 bytes of margin. Neither replaces the larger-margin v3.

## Measured tradeoff

Six measured balanced AB/BA rounds used identical prepared host ctypes
ABI inputs and checked output agreement. In the final run median elapsed
times, v2 → v3, were:

- All 24,072 cases: 97.978ms → 127.771ms.
- Mode 0 (unusable): 8.351ms → 8.551ms.
- Mode 1 (ordinary): 82.125ms → 82.397ms.
- Mode 2 (fast/boost): 20.409ms → 26.041ms.

These are observed host-call medians, not kernel timing or a performance
qualification. v3 trades extra pure computation for a larger stack margin;
the total and fast-mode median are slower in this measured run. v2 remains
an independent valid candidate and neither is automatically selected for
production. Real interrupt/caller stack, live zone sampling and complete
buddy/default integration, physical frame lifetime and Linux release
acceptance remain HOLD.
