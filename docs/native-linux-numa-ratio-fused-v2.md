# Native fused immutable NUMA ratio proposal

This independent single-object candidate preserves the exact original
copied NUMA ratio snapshot and return/validity contract from
[the typed NUMA ratio proposal](native-linux-numa-ratio-proposal-v1.md).
It inlines that already proved reciprocal multiplication-high
contribution in the node summation loop, avoiding the separate
provider invocation. The actual original two-object typed route
and provider stay unchanged, with no default route change, live
NUMA/node/zone/config access, or reclaim operation.

The original 2/3/5/6 zone-type input profiles, ratio 0..100,
per-zone unsigned multiply wrap before division by 100, separate
integer truncation then node sum, and target-node selector all
remain unchanged. The reciprocal constant, four 32x32
multiply-high decomposition, and one correction are as previously
proved; only function placement differs. The native export is
distinct and the original typed provider is not claimed identical
to the fused machine text.

Reproduce with the previously verified full typed route directory:
```sh
python3 -I -S -B tests/linux_numa_ratio_fused_v2_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --baseline-dir "$VERIFIED_NUMA_RATIO_OUTPUT" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-numa-ratio-fused-v2.json):
the previous original-C libraries and native source-object receipts
are verified by exact bytes; the previously verified two objects
were independently re-admitted/linked and their complete library
matched the retained original. The old and fused native arms each
actually replayed all 10,469 identical requests, matching 10,440
defined original C calls across four profiles and 29 adapter
refusals. Original digest unchanged. The fused gate24 actually
admits one object, one ABI record and zero relocations. Nine
compiled admitted semantic mutants detected and two malformed
graphs left output canaries untouched; 14 original protected
read-only/inaccessible input calls passed. A real protected
16KiB host thread replayed every 10,469 fused case with retained
4KiB caller reserve and two actual guard faults.

Raw 3704 / conservative 15232 passes the unchanged 16384-byte
isolated gate (1152-byte margin), unlike original linked
raw4232/conservative16816 HOLD. Six same-input AB/BA host
medians of 24.42ms old and 24.87ms fused (initial observation
32.03ms/30.12ms) do **not** establish a speed improvement.
This is a stack qualification improvement only, never a claim of
real kernel/IRQ integration, NUMA state access or actual production
deployment.
