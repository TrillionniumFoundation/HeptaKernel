# Native immutable PCP free-batch count

This isolated HIA scalar implements original Linux 7.3.4
`nr_pcp_free` from commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The source
function returns a count on copied metadata only; no actual PCP
list, freeing, reclaim, zone state, flags or default path is read
or altered. The original C fixture invokes the exact source body on
private local fields. It preserves the original ordered
`__clamp` expression in evaluation-once signed locals.

The six u64 scalar words are count, batch, high, signed-short
free_count's storage bits, free_high flag, and PCP batch scale.
count/batch/high are 0..INT_MAX; free_count bits are 0..65535;
flag is 0/1, scale 0..6 (the actual Kconfig range). The original
free_high branch takes priority and returns min(count,batch<<scale);
its shift is refused if the signed result would overflow. Otherwise
high<batch returns 1. The original subsequent clamp evaluates the
upper bound first: max_nr_free=high-batch, min_nr_free=batch,
and signed-short free_count >= upper returns upper even if the
runtime bounds are reversed, else free_count <= lower returns
lower, else free_count. This is intentionally not a mathematical
clamp with reordered bounds. Bad domain or reached signed shift
overflow returns UINT64_MAX, outside the original nonnegative
signed-int result range.

Reproduce:
```sh
python3 -I -S -B tests/linux_nr_pcp_free_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-nr-pcp-free-v1.json):
four fully locked original blobs; two new exact excerpts and eight
inherited excerpts from the PCP high feedback source fixture.
Actual gate24 admitted one object, one ABI record, zero relocations.
56,548 native calls matched independent model and 45,621 original
C calls across seven separately compiled UBSan scale profiles.
The original-defined branch counts include 17,261 free,
10,371 disabled, 8,109 normal clamp and 9,880 reversed runtime
clamp cases; 10,915 reached signed shift overflow and 12 invalid
domain cases were adapter refusals and not executed as undefined C.
Nine compiled admitted semantic mutants were detected and two bad
graphs refused with untouched canaries. A real protected 16KiB
host pthread replayed all 56,548 scalar cases, preserving a
4KiB caller reserve and two actual guard faults.
Raw stack 1752/conservative 9376 meets the unchanged 16384-byte
gate; this does not qualify any actual kernel/IRQ caller or
production deployment.
