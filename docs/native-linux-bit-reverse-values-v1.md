# Copied generic bit-reverse scalar values

Four isolated scalar functions reproduce the numeric results of bitrev8,
bitrev16, bitrev32 and bitrev8x4. Each accepts a copied integer and
preserves the original unsigned input-width truncation. The bitrev8x4
function reverses bits independently within each original byte lane
without reordering bytes. No real pointer, device or hardware state is
read or operated; no production path changes.

The pinned Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` constant
mask/shift macros, public macros, generic table and generic bit reversal
helpers are byte-exact, as are the original compiler-builtin swab32
macro and alias for the 8x4 generic composition. The HIA uses only
unsigned copied-value mask swaps, not a new table or hardware instruction.
The independent model reverses bit strings directly.

The original generic 32-bit helper left-shifts a promoted u16 into
signed int; strict UBSan actually rejects when the reversed low
16-bit helper result has its high bit set (input bit 0 set). In 8x4
the original byte swap moves input bit 24 to that position. Two
separate original UBSan controls prove these specific failures.
The original constant u32 masks are defined for the entire input
domain, so the HIA is compared against that arm for every row.
Strict generic/public comparisons cover only cases where the
original promoted shift is representable; explicit separate
`-fwrapv`+UBSan generic/public profiles are compared on all rows.
This is a measured compiler profile, not an assumption of a live
kernel build or a claim that the strict original UB becomes defined
without it.

104,340 original constant / independent / actual HIA cases match,
including exhaustive all 256 8-bit and 65,536 16-bit values plus
high-bit truncation controls; 16,137 each for 32 and 8x4. Strict
generic and runtime public each evaluated 88,069 defined cases,
with 8,193 and 8,078 excluded strict UB cases for 32 and 8x4,
respectively. Explicit wrap generic and public each evaluated all
104,340. Eight actual compiled mutants detected, two malformed
typed graphs refused; actual gate24 one object/four records/zero
relocations. Exact loaded machine text matches linked bytes.
Actual raw bounds 1,128/1,256/1,384/1,128 and conservative
7,504/7,888/8,272/7,504 all <=16,384. Full actual protected
16 KiB host thread, 4 KiB caller reserve and two guard faults.
Production and full Linux acceptance remain HOLD.

```sh
python3 -B tests/linux_bit_reverse_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-bit-reverse-values-v1.json`.
