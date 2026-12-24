# Copied scalar mask-shape arithmetic

This isolated ordinary numeric candidate uses the pinned original
`field_multiplier`, `field_mask` and `field_max` definitions in
Linux `include/linux/bitfield.h`, commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
It does not implement FIELD_FIT, real register operations, bitfield
encoding or replacement, any pointer, memory/device access, permission,
configuration or live state.

The one explicit two-word ABI accepts mode 0 for mathematical shape
status (0 bad noncontiguous, 1 zero, 3 contiguous nonzero), mode 1 for
the numeric low multiplier, and mode 2 for the normalized contiguous
mask. Invalid shapes/modes return 0; mode 2 zero also returns 0 as
an explicit adapter refusal rather than original division by zero.
Mode 1 zero is original-defined 0. The status is an adapter, not an
original runtime validity result. The normalized calculation uses the
fixed #442 unsigned division object, pinned by source and compiled
object identity.

33,255 real HIA calls include each of the 2,080 contiguous nonzero masks,
zero, 27,000 invalid-shape calls and 12 invalid modes. The original C
UBSan macro fixture executes 6,241 actual calls on literal masks:
multiplier, normalized mask and smallest-fitting unsigned field_max,
plus original-defined multiplier zero. Four distinct actual invalid
literal builds fail with the original bad-mask diagnostic; original
zero mask division fails UBSan. Seven compiled semantic mutants
(including the same-ABI incorrect division provider) are detected;
three malformed typed graphs refused with unchanged output.
The actual typed graph has 2 objects, 8 records and 1 relocation.
Raw stack 2,088 -> conservative 10,384 <=16,384; actual protected
16 KiB host thread replays every row with 4 KiB caller reserve and
two guard faults. Exact register-only DIV rcx bytes were checked in
the whole linked image for the scoped analyzer extension, with
register-SP and memory encodings refused. No shared analyzer change.
Real kernel call-chain, whole Linux acceptance and production remain HOLD.

The first attempt compiler returned nonzero with empty stdout/stderr
on its initial source; duplicate local names were removed. The second
attempt completed semantic tests and original controls before the
existing stack analyzer refused previously unsupported DIV rcx.
The final attempt repeats the full corpus and controls with the scoped
exact-byte decoder extension. No earlier pass was inferred from either
failed attempt; the early source hash was not recorded.

```sh
python3 -B tests/linux_field_shape_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --output /absolute/new/output-directory
```
