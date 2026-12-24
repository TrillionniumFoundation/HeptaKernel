# Native source-compatible PCP allocation stack reduction

This independent HIA scalar-output readbuf candidate keeps the exact
80-byte immutable input, output modes, original source lock and
defined-domain behavior of
[original nr_pcp_alloc proposal](native-linux-nr-pcp-alloc-proposal-v1.md).
The original provider is unchanged; this candidate uses a distinct
export symbol and does not switch any real kernel/PCP/allocator,
IRQ caller, zone flags or production provider.

The old implementation used branching blocks carrying state across
the function. The fused implementation decodes the original copied
words once, then evaluates a straight-line unsigned selection
network. Domain validation precedes all checked shifts. The order-0
shift uses a safe zero placeholder if copied factor is >=32; its
result is never accepted on an order-0 reached invalid path.
If factor<=31, base_batch<<factor fits the unsigned u64 machine
even where the original would be invalid as signed int. Actual
original signed validity is selected only for order-0 and reached
growth. The candidate high+batch is within u64, and the original
signed result is refused only in the original enabled-growth
branch. For defined reached order-0, high remains >= base_batch,
so high-count-base_batch >= -count: the candidate uses zero
instead of negative spare only to compare against the nonnegative
base. All final outputs, including initial disabled return and
unchanged factor, are selected in the original precedence.
Unchosen unsigned candidate calculations do not execute the
original undefined C expression.

Reproduce:
```sh
python3 -I -S -B tests/linux_nr_pcp_alloc_fused_readbuf_v2_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-nr-pcp-alloc-fused-readbuf-v2.json):
fresh independently recompiled old provider matches original
object/library and complete 336,378-case receipt. New and old
native arms each replay all 336,378 exact old inputs, matching
301,296 actual original C calls across seven nonrecovering UBSan
profiles plus 35,082 original-domain adapter refusals. Original
corpus digest is unchanged. Actual native typed gate24 admits
one object, one ABI record and zero relocations. Forty-two actual
protected input calls, fifteen genuine compiled admitted semantic
mutants and two graph refusals with untouched canaries. A true
16KiB host pthread replayed all 336,378 new rows while verifying
a 4KiB caller reserve and two actual guard faults.

Raw stack 3576 / conservative 14848 passes unchanged 16384
bound, 1536-byte margin (old raw5272/conservative19936 HOLD).
Latest six AB/BA same-readbuf direct host medians over 301,296
valid rows: old 1220.13ms and fused 765.84ms; initial measured
1005.37ms and 665.92ms. This is host execution with identical
ctypes/readbuf input, not real kernel workload throughput.
No actual kernel or IRQ call chain or default provider is
qualified or modified.
