# Anonymous supplied pattern numeric shift tables only

This independently qualifies the original `compute_prefix_tbl` and
`subpattern` numerical preprocessing functions from pinned
`lib/ts_bm.c`. There is no text input or text matching, matcher,
registry, callback, logging, network or filtering operation here.
Do not interpret this as an actual kernel matching or policy route.

The ordinary candidate `native_linux_sched_supplied_bm_shift_tables_v1
(readbuf,mutbuf,u64)->u64` accepts an anonymous caller-supplied byte
pattern of length 1..64 and exact disjoint output view of
4*(256+length) bytes. Flags are only 0 or the original numeric
TS_IGNORECASE=2; auto-loading and any other flags are excluded.
Output consists of 256 little-endian u32 bad-character entries
followed by length little-endian u32 good-suffix entries. Status
0 succeeds; invalid shape or flag returns -22 without any write.
The input is immutable. View disjointness follows the ordinary
readbuf/mutbuf caller contract, not arbitrary pointer acceptance.
No allocation, actual matcher or original registry/init routine is
called.

Case-insensitive input normalization and the lowercase alternate
bad-entry use two real typed imports of the existing canonical
#438 ctype source/object: `native_linux_toupper_v1` and
`native_linux_tolower_v1`. Thus even extended original Linux byte
class behavior is preserved rather than substituted by a generic
ASCII or Unicode routine. Both import relocations are real;
missing-provider link refuses, and a compiled wrong provider
changes designated case-normalized results while leaving a
case-sensitive controlled result unchanged.

For the admitted size, original suffix trials are bounded integers:
i=n-g >=1 for 1<=g<n, and 1-g<=j<i. Initial x=n-1 and
y=j+g-1 satisfy 0<=y<x. Both decrement while equal; reaching y=0
terminates before any negative read. If the compared g bytes
exhaust before y, then j>=1, so the preceding-character indices
i-1 and j-1 are valid. All table values fit 1..64, hence the
little-endian stores write valid original u32 values. The independent
model compares anonymous slices rather than mirroring the
decrementing original function.

Exactly the original complete table helper bodies and original
ctype definitions/table are extracted into a copied ordinary
local-field C wrapper. The full original matcher/registry/init
routines are deliberately never compiled or executed. A corpus of
2,547 anonymous patterns and both flags yields 5,094 table rows
and 1,376,856 numeric entries, including every length 1..64,
repeated byte patterns and extended case normalization (892 rows).
Actual ELF64 host and real ELF32 i386 QEMU O0/O2/UB trap original
C outputs are all byte-identical. All tables match the independent
slice model and both native cold links plus reverse link;
10 invalid view/flag guards preserve output completely and
three compiled table mutants plus the wrong external provider
control are detected. This is an isolated preprocessing
candidate only, and physical i386 HIA remains HOLD.

```
python3 -B tests/test_linux_sched_supplied_bm_shift_tables_v1_native.py \
 --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
 --original PINNED_WHOLE_SOURCE_DIR --provider-root PINNED_PROVIDER_DIR \
 --build NEW_BUILD
```
