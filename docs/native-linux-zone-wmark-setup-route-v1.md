# Native copied whole-zone watermark setup route

This independent typed route binds the existing native
`native_linux_zone_wmark_setup_proposal_v1` scalar provider to the
original Linux lowmem aggregation and selected-zone arithmetic.
It is locked to Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The original C fixture uses genuine first/next pgdat and next_zone
source functions, for_each_zone macro, zone_idx and is_highmem source,
then the original lowmem aggregate loop and original subsequent
watermark arithmetic over a private copied node array. No actual
kernel memory, lock, publication, trace, CPU, flags, real topology or
default provider is accessed or changed.

Snapshot header (7 little-endian u64 words): mode (0 min, 1 low,
2 high, 3 promo, 4 boost, 5 validity), type count (2, 3, 5, 6),
online-node count (1..16), target node index, target zone index,
min_free_kbytes (0..INT_MAX), scale factor (1..3000). Exactly
node_count*types u64 managed-page values follow, in original
node-major/zone-index order. The types correspond to the original
minimum NORMAL/MOVABLE or DMA/DMA32/NORMAL/MOVABLE/DEVICE enum
profiles, with optional HIGHMEM enum slot. The 3/6 HIGHMEM fixture
profiles exercise the original source condition under the same
64-bit integer model, not a claim of deployable x86-64 HIGHMEM kernel
configuration. A copied node count of zero or bad domain/length is
refused before accessing row values. The lowmem sum includes all
non-HIGHMEM, non-MOVABLE areas and wraps modulo 2^64 as in the
original; an empty/zero-after-wrap denominator is refused before
the original undefined divide. The target zone uses the same
special predicate and exact scalar ABI. Mode 5 distinguishes a
legitimate UINT64_MAX field value from invalid input.

Reproduce:
```sh
python3 -I -S -B tests/linux_zone_wmark_setup_route_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Measured evidence](evidence/native-linux-zone-wmark-setup-route-v1.json):
eight complete source blobs, nine exact new excerpts and 18 inherited
excerpts. The independently recompiled prior scalar provider matches
the previous exact object/library and full 81,419-case/provider
receipt; no rewritten provider is substituted. The actual native
typed gate24 admits two objects, three ABI records and one relocation.
Route replay: 26,961 HIA calls, 26,016 original defined C calls
(two/three/five/six zone profiles: 5760/6660/6816/6780)
and 945 adapter refusals including 912 observed guarded C
zero-denominator refusals, never executing the original undefined
division. Eight separately compiled admitted route semantic
mutants and one actual admitted wrong-provider semantic mutant
were detected; three malformed typed graphs refused with untouched
output. Twenty actual read-only / inaccessible-input guard probes
passed. The protected 16KiB host pthread replayed all 26,961 cases
with retained 4KiB caller reserve and two actual guard faults.

Actual linked stack raw 6088/conservative 22384 exceeds the unchanged
16384-byte bound, **HOLD** for deployment despite behavior and
isolated thread evidence. Original scalar's conservative 14464 bound
is unchanged and passes independently. No whole real kernel or IRQ
calling path has been qualified.
