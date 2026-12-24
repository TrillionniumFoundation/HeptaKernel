# Copied pair prefix-weight values (read-only numerical composition)

Two explicit copied pairs of unsigned 64-bit numbers, and a copied
prefix length in 0..128, return only the original set-bit count of
their intersection or left-minus-right bit pattern. No actual bitmap
pointer, page, allocator, device, address, permission or system state
is accessed or changed. No bitmap write operation or production
path change is implemented.

The byte-locked original Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`lib/bitmap.c::__bitmap_weight_and` and `__bitmap_weight_andnot`
return their actual original BITMAP_WEIGHT macro over two private
fixture arrays. The native path computes copied AND/ANDNOT pair
values and calls the already qualified four-word copied prefix
provider with two trailing zero scalar values. Its shared hweight64
provider and intermediate prefix provider both rebuild twice and
match original recorded object hashes, not alternate implementations.
Actual typed gate24 three objects, nine records, three relocations.
This is a bounded numerical adapter; prefix >128 is refused as
UINT64_MAX, not a claim that the original with larger actual buffers
is inherently undefined. Both native and original ignore numerical
suffix after the selected prefix.

21,744 actual native calls match independent wide prefix math;
43,344 original C UBSan calls across FAST_MULTIPLIER absent/present,
including 129 prefix lengths and 6,192 prefix-preserving suffix
complement pairs. 72 out-of-adapter rows refused. Eight actual
compiled semantic mutants detected, including accepted same-ABI
wrong prefix and wrong hweight providers; four malformed graphs
refused without output writes. Exact loaded machine text checked.

**Strict connected stack HOLD:** AND raw 4,424, conservative 17,392;
ANDNOT raw 4,472, conservative 17,536, both exceeding unchanged
16,384. The isolated underlying four-word prefix provider remains
at its independently qualified 14,272; it does not qualify its linked
caller. Actual protected 16 KiB host pthread replay of all 21,744
calls, 4 KiB verified caller reserve and two guard faults passed
but does not override the conservative gate. Original failed stack
run preserved. Whole Linux and production acceptance remain HOLD.

```sh
python3 -B tests/linux_copied_bitmap_pair_weight_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
