# Copied four-word prefix weight

This isolated function consumes four explicit copied u64 scalar words
and a finite copied bit-count parameter 0..256; it returns only the
number of set bits in the selected prefix. No actual bitmap pointer,
memory owner, page, device, configuration or physical state is
queried or modified. No actual bitmap operation, allocation policy
or default/production path changes.

Exact original `lib/bitmap.c::__bitmap_weight` and `BITMAP_WEIGHT`
at Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` are locked with
original BITMAP_LAST_WORD_MASK and hweight_long/generic software
helpers. The original C fixture uses a private copied array of four
words and only evaluates the bounded original prefix, not a real
bitmap. Native arguments are scalars, so this does not claim the
same actual memory-read boundary, but the original selected prefix
and tail-masked numeric result are preserved. Values >256 are outside
this finite adapter, refused as UINT64_MAX (disjoint from valid
0..256), not a claim that larger original arrays are inherently
undefined. Zero bits returns zero; full-word and partial-tail
selection are explicit. The actual fixed hweight64 native dependency
from this line's commit `8e503f5527a6e0af45e8002a214a8d98c62ad508`
recompiles twice and matches the independently recorded object SHA.

18,028 actual HIA calls agree with independent 256-bit prefix math.
17,986 defined rows correspond to 35,972 original C UBSan calls
(FAST_MULTIPLIER present/absent); 42 finite-adapter refusal rows.
All 257 prefix lengths, including zero and full 256, are covered;
7,710 independently generated prefix-preserving complementary
unused-suffix pairs confirm no numerical suffix influence.
Nine real compiled semantic mutations (including same-ABI wrong
shared hweight provider) detected; three malformed graphs rejected
without writing output. Actual gate24 two objects, six records, one
relocation. Exact loaded machine text checked. Raw 3,384,
conservative 14,272 <=16,384; actual protected 16 KiB host pthread
replay all 18,028 calls, verified 4 KiB caller reserve and two guard
faults. Full Linux and actual kernel deployment remain HOLD.

```sh
python3 -B tests/linux_copied_bitmap_weight_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-copied-bitmap-weight-values-v1.json`.
