# Linux watermark boost: native immutable snapshot proposal

This opt-in HIA slice is source-locked to Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It stages only the scalar
proposal from `boost_watermark` and the caller's conditional
`ALLOC_KSWAPD` mark as a would-mark boolean. It does not modify a live
zone, flags, pages, reclaim state, wake a task, or select the production
provider. The local original-C fixture evaluates the original function
and branch in disposable local data; its min/max adapters use equivalent
type-equal unsigned evaluation-once expressions. Six original full source
blobs and nine exact excerpts were verified.

The isolated scalar ABI has six unsigned 64-bit words: sysctl factor
(0 through INT_MAX from the original min-zero signed-int sysctl), kdump
(0/1), pageblock order (0–10 in this fixture), managed pages, high watermark,
and current boost. The latter three include every unsigned 64-bit word.
The original unsigned quotient/remainder mult_frac operation and final
addition wrap modulo 2^64. The independent model uses Python wide
integers and explicit wrap. False leaves the proposed value unchanged;
true may also propose the existing value. Out-of-domain scalar arguments
return UINT64_MAX. The decision distinguishes an invalid value from a
legitimate UINT64_MAX result.

The native typed consumer accepts exactly 64 immutable bytes: mode
(0 decision, 1 proposed value, 2 would-mark), the six scalar words,
and unsigned 32-bit alloc_flags carried as a u64. Readonly status is
returned as a scalar; there is no output mutation. Wrong length, mode,
flags or scalar domain returns UINT64_MAX. The original typed prelink
gate24 actually admitted 2 objects, 5 records and 2 relocations, using
the two original native providers and the separate native consumer.

Reproduce using:
```sh
python3 -I -S -B tests/linux_watermark_boost_proposal_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

Evidence: [actual replay](evidence/native-linux-watermark-boost-proposal-v1.json).
There were 67,340 scalar HIA calls, including 67,328 original C/model
and 12 adapter-only refusals; the protected 16KiB pthread independently
replayed all 67,340 with a verified 4KiB caller reserve and two actual
guard faults. The typed route recorded 168,352 HIA calls (168,320
original-C/model, 32 adapter refusals), 6 separate length refusals and
12 actual guarded read-only/invalid-pointer calls. Eight scalar code
mutants and two admitted typed-consumer semantic mutants were detected;
three malformed graph cases refused with untouched output.

The scalar raw/conservative stack bounds are 2712/12256 and 2760/12400
bytes. The actual linked consumer raw/conservative bound is 4584/17872,
which **fails** the unchanged conservative 16384-byte gate. It remains
HOLD for integration, independently of behavioral evidence. No real
kernel/interrupt calling-chain or deployment qualification is claimed.
