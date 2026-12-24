# Native source-compatible PCP high readbuf stack improvement

Two independent readbuf candidates retain the exact original
88-byte immutable PCP high snapshot, field order, signed-domain
rules, returned threshold/new high/validity, and original
branch-specific refusal contract. The prior readbuf provider
and distinct four-word packed ABI remain unchanged:
[original readbuf](native-linux-nr-pcp-high-proposal-v1.md),
[packed scalar](native-linux-nr-pcp-high-packed-v2.md).

* The actual typed adapter v2 parses and validates the full
  original readbuf, then packs the four words and calls the exact
  already verified packed v2 provider through an actual typed
  import. The native linked graph admits two objects, three ABI
  records and one relocation. It remains HOLD on stack.
* Fused readbuf v3 uses the original readbuf fields and validation
  directly. Its arithmetic selection network byte-identically
  matches the checked packed v2 evaluation block, without nested
  packed-provider call or distinct ABI translation; only the
  decoder differs. Actual gate24 admits one object, one ABI
  record and zero relocations. It meets the hard isolated stack
  bound, but does not replace the old provider by default.

Both only calculate copied scalars, with no live PCP, page, IRQ,
zone flags or kernel state access. Only actually reached source
branch validity is chosen; unselected unsigned candidate values
do not invoke original undefined signed arithmetic.

Reproduce:
```sh
python3 -I -S -B tests/linux_nr_pcp_high_fused_readbuf_v3_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-nr-pcp-high-fused-readbuf-v3.json):
fresh replay of the exact original readbuf and packed v2 providers;
all previous source identities and receipts verified. Original
readbuf, typed adapter and fused readbuf each execute all 100,948
same raw rows; all match 65,742 original C defined calls across
seven nonrecovering UBSan profiles, plus 35,206 adapter-only
refusals. Exact original corpus digest is unchanged. Sixty-eight
actual read-only/inaccessible guard calls across both candidates
passed, seventeen compiled admitted semantic controls detected
(5 adapter, 11 fused and one genuinely admitted wrong packed
provider) and five malformed graph cases refused with untouched
canaries. Real 16KiB protected host pthreads each replayed all
100,948 rows with verified 4KiB caller reserve and two actual
guard faults per arm.

| Candidate | Raw stack | Conservative bound | Original 16KiB gate |
|---|---:|---:|---|
| Original readbuf | 5304 | 20032 | HOLD |
| Packed scalar v2 (distinct ABI) | 2856 | 12688 | PASS |
| Actual typed readbuf adapter v2 | 5064 | 19312 | HOLD |
| Fused original-shape readbuf v3 | 4024 | 16192 | PASS (192 bytes margin) |

Latest six AB/BA same-readbuf host input medians over 65,742
valid rows: old 212.04ms vs typed adapter 186.96ms; separately
old 268.17ms vs fused 187.19ms. Initial measured medians old
206.76 vs adapter 180.56ms, old 216.84 vs fused 138.68ms.
The readbuf timing includes native packing when using the adapter;
it is not real kernel throughput. Strict original gate preserved
and real interrupt/caller headroom/deployment remain unqualified.
