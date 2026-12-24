# Native immutable PCP allocation count and feedback proposal

Independent source-locked HIA evaluation of original Linux 7.3.4
`nr_pcp_alloc` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This calculates
an original batch count and proposed high/alloc_factor from a copied
snapshot. It does not allocate any page, access or modify actual PCP,
zone or flags, perform locking, call a real allocator or select a
production path. Original C evaluates its exact complete function on
private local fields and copied flag only.

The 80-byte readbuf holds ten little-endian u64 words: mode (0
original returned batch, 1 proposed new high, 2 proposed new
alloc_factor, 3 validity), old high, min, max, base_batch, count,
order (0..10), u8 alloc_factor bit value 0..255, configured maximum
scale (0..6), below-high flag (0/1). Original signed int values
are nonnegative through INT_MAX, min<=max. The copied u8 factor
may exceed configured scale; the original increment comparison
and branch-specific shift definition are preserved, not sanitized
into a different proposal. Invalid shape/domain or reached
undefined signed arithmetic refuses with UINT64_MAX.

The original initial clamped high precedes disabled return 1.
Only order-0 reaches base_batch or factor shifting: shift count
>=32 or signed-result overflow is refused. Only when high_min
differs from high_max and below-high is false does original
high+batch execute; an overflowing signed sum is refused before
C execution. On reachable order-0 subtractions, high>=base_batch:
thus high-count-base_batch >= -count >= -INT_MAX, so neither
signed sequential subtraction underflows. The native compares
nonnegative equivalents when the signed spare is negative; it
preserves max(spare,base_batch), the original conditional factor
increment, batch cap and final max(batch>>order,2) only for
batch>1. All three original values and validity are distinct.

Reproduce:
```sh
python3 -I -S -B tests/linux_nr_pcp_alloc_proposal_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Measured evidence](evidence/native-linux-nr-pcp-alloc-proposal-v1.json):
four original source blobs and two new exact excerpts plus eight
inherited PCP source excerpts. Actual native gate24 admitted one
object, one ABI record, zero relocations. 336,378 native calls
matched independent model and 301,296 actual original C calls
across seven separate nonrecovering UBSan profiles. Scale0
original u8 comparison against zero produces a compile-time
type-limits warning; only that profile suppresses this warning,
without changing the original expression. The 35,082 adapter
refusals include 9,764 reached shift-count overflow, 6,288
shift-value overflow, 19,004 reached high-add overflow,
21 bad domain and five bad shape. No undefined C invocation
is counted as original-defined.
Forty-two actual read-only/inaccessible guard-page probes passed,
14 admitted compiled semantic mutants were detected, and two
malformed graphs left output canaries untouched. A real protected
16KiB host pthread replayed all 336,378 rows with verified 4KiB
caller reserve and two actual guard faults.

Raw stack 5272/conservative 19936 bytes fails the unchanged
16384-byte bound. This candidate remains **HOLD** for real kernel
or IRQ integration/production despite isolated host behavior.
