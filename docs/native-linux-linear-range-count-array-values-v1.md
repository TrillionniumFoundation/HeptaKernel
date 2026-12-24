# Copied abstract count aggregation for a finite range tuple

The original `linear_range_values_in_range_array` numerical count
aggregation is evaluated for 0, 1 or 2 explicit copied low/high
index-bound pairs. There is no actual range array access, device,
selector configuration, register, voltage, pointer, permission,
state or production change. This is a finite numeric adapter, not
a claim about arbitrary-length arrays.

Pinned Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` exact struct,
single-count and array-count source are compiled with the original C
using only a private local fixture. Counts are original unsigned u32
wrapping values; C assigns each to int (actual GCC two's-complement
narrowing), returns zero immediately if a count is zero, and accumulates
signed int. HIA uses the fixed originally qualified single-range count
object, casts each copied count to signed i32 then widens to i64, and
refuses reached additions outside the original i32 defined range.
An unreachable second count is not used when original count zero
causes early return. Array count >2 is finite-adapter refusal, not
an original-intrinsic UB claim. UINT64_MAX refusal is disjoint from
the original u32-defined result.

The already qualified exact single-range object and its original
division provider both recompile twice to the independent pinned
object hashes. Actual gate24 three objects, 11 records, five
relocations (the fixed provider's unused-in-this-entry division
dependencies are still genuinely linked). 23,539 actual native calls
agree with independent original-step math; 21,636 defined original
C UBSan calls agree, 12 finite-adapter refusals, 1,891 reached signed
UB refusals. 281 first-zero early-stop rows. Two actual original
signed-overflow UBSan subprocesses fail. Nine real compiled semantic
mutants (including wrong same-ABI count provider) detected, four
malformed graphs refused without output writes. Actual loaded machine
text checked.

Early inherited decoder refusals retained; local stack verification
admits exact actual MOVSXD 4863c0 rax,eax and SETGE/SETLE AL encodings
0f9dc0/0f9ec0, nonmatching stack/memory forms refused; shared analyzer
unchanged. Actual raw 2,600, conservative 11,920 <=16,384.
Full 23,539 actual calls replayed on protected 16 KiB host thread,
with 4 KiB verified caller reserve and two guard faults. Full Linux
and actual deployment remain HOLD.

```sh
python3 -B tests/linux_linear_range_count_array_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
