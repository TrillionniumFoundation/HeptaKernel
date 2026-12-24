# Copied closest sorted integer tuples (finite scalar candidate)

Eight scalar functions cover the original ascending or descending
closest-value selection on 1, 2, 3 or 4 explicitly copied signed LP64
numbers and reference value. They return only the original index or
UINT64_MAX refusal. Native inputs are scalar arguments, not pointer or
actual device data reads. The original C oracle uses a private local
fixture array. No real array, hardware, configuration, state or
production path is accessed/changed. Arbitrary-sized arrays are not
claimed by this finite tuple candidate.

The exact pinned Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`include/linux/util_macros.h` ascending and descending macros are
compiled without changing their sequence. The explicit sorted
document contract is checked independently before native arithmetic.
The original low-to-high neighbor visitation preserves the signed
sum, truncation-toward-zero midpoint, and only the two reached
difference computations. A reached signed overflow refuses before
the operation; an unreachable later overflow does not cause refusal,
because the original already selected its index. Equal distances
preserve the original lower-value tie, and negative odd midpoint
rounding uses original C signed division. Unsorted refusal is a
documented precondition, not asserted to be actual intrinsic C UB.

Three exact shared #442 providers are reused, not rewritten: signed
division, integer overflow flags, and its required wide-product
dependency. All three source blobs and twice-built native object
SHA values equal the independently qualified pins. Actual graph24
has four objects, 30 typed records, seven PLT32 relocations (three
overflow dependency sites, four caller sites). All actual loaded
native text matches linked text.

38,026 native calls match independent original-step wide math;
29,577 defined rows additionally match actual original C UBSan.
2,280 unsorted rows and 6,169 reached signed UB rows are refused.
Six actual original UBSan subprocess controls genuinely report
signed overflow (sum, left difference, right difference in both
directions). Nine real compiled semantic mutations (including
same-ABI wrong shared overflow provider) detected; four malformed
graphs refused without writing output. An initial observationally
equivalent <= mutation was not detected, and its actual failed
negative-control report is retained, not counted as detected.

The inherited stack analyzer initially rejected SETLE AL. Scoped
local verification admits only exact AL flag writes SETL/SETLE
0f9cc0/0f9ec0 and signed register-only CQO/IDIV 4899/48f7f9;
memory and stack-pointer forms rejected, shared analyzer unchanged.
Actual raw 760/3,048/3,416/3,816 and conservative
6,400/13,264/14,368/15,568 for tuple sizes 1..4, both directions.
All eight <16,384 with worst margin 816 bytes. Actual protected
16 KiB host pthread replayed 38,026 calls, verified 4 KiB caller
reserve and two guard faults. Full Linux and kernel deployment
remain HOLD; this is an isolated bounded tuple result.

```sh
python3 -B tests/linux_closest_tuple_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-closest-tuple-values-v1.json`.
