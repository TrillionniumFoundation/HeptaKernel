# Native exact packed PCP high with reduced stack

An independent four-u64 scalar ABI for the existing immutable
original Linux `nr_pcp_high` proposal. The prior readbuf provider
and its original source lock remain unchanged. This candidate has
a deliberately distinct typed ABI and is not substituted for a
real PCP provider. No actual PCP, flags, page, IRQ or production
state is accessed or changed.

Packed words (least significant bits first):
1. bits 0..31 old high, 32..63 high_min;
2. bits 0..31 high_max, 32..63 batch;
3. bits 0..31 count, 32..47 signed-short free_count storage,
   bits 48..63 reserved zero;
4. bits 0..1 mode (0 threshold return, 1 new high, 2 validity),
   2 free_high, 3 reclaim-active, 4 below-high, 5..7 configured
   scale (0..6), bits 8..63 reserved zero.
All five signed-int state words are nonnegative through INT_MAX,
min<=max. Reserved fields, bad mode/scale or reached original
signed-branch overflow refuse with UINT64_MAX.

The old branching packed attempt still exceeded the unchanged
16KiB conservative gate (raw 4632 / 18016). This separate
implementation uses a selection network rather than stacked
paired branch arguments/helpers. Unsigned candidate shifts and
adds are precomputed in u64: the maximum batch times 64 is below
2^37; positive short plus batch is below 2^32. Signed-short
negative values are decoded exactly and negative growth need is
clamped to zero solely for comparison against nonnegative high.
Every original potentially undefined signed operation is masked
by the original reached-path validity selection in order:
initial zero, free_high, reclaim, fixed, below, grow/keep.
No original invalid signed operation is executed in the C
fixture. The selection network does not assert validity of
unchosen signed paths. Actual model/old/native/C differential
and semantic mutants validate the original priority and domain.

Reproduce:
```sh
python3 -I -S -B tests/linux_nr_pcp_high_packed_v2_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-nr-pcp-high-packed-v2.json):
the original 100,948-case source-locked readbuf and seven UBSan
C profiles are independently recompiled/replayed with exact
provider object/library and receipt. All 100,928 old representable
rows match both native ABIs and the independent model, including
65,742 original C calls. Twenty old unrepresentable rows are
verified actual refusals in the old ABI and never silently packed.
The new ABI additionally refuses 12,018 reserved-bit inputs;
112,946 total new native calls. Actual native typed gate24
admits one object, one ABI record and zero relocation. Fifteen
compiled admitted semantic mutants detected and two malformed
graph refusals preserved output canaries. A real protected
16KiB host thread replayed all 112,946 new cases with verified
4KiB caller reserve and two actual guard faults.

Raw 2856/conservative 12688 passes unchanged 16384 bound
(3696 bytes margin, old readbuf raw 5304/conservative 20032).
Six AB/BA latest direct-host prepacked input medians were
203.78 ms for the old readbuf and 80.25 ms for new packed
(65,742 equal valid inputs, earlier 195.99/64.35 ms).
This excludes packing and kernel costs, and is not a kernel
throughput claim. No old readbuf caller has been switched.
Actual end-to-end packed adapter, kernel/IRQ call-chain and
production integration remain unqualified.
