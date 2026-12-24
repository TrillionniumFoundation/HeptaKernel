# Copied integer product-high-bit values

Four isolated scalar functions return the original ordinary integer
multiplication/high-bit arithmetic: raw 32-bit product, 32-bit
high-bit slice, 64-bit generic LP64 slice, and the original generic
32-bit arithmetic branch for a 64-bit input. They are noncryptographic
numerical values only. No pointer hashing, real address, hash table,
security decision, device, system state or configuration is accessed
or modified. No production routing changes.

Exact original `include/linux/hash.h` integer functions and constants
from Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` are locked,
excluding pointer functions. Original C controlled LP64/32-math
preprocessor branches run under UBSan; the 32-math branch is not a
real 32-bit target qualification. The independent model uses
arbitrary precision and explicit original unsigned reductions.
Raw32 and hash32 preserve low-32 input narrowing. Slice adapters
accept explicit bits 1..32 for the 32-bit product and original
32-math branch, and 1..64 for the original LP64 generic branch.
The original LP64 helper returns u32, including defined shifts
with bits >32, so final low-32 truncation is retained. Invalid
bit-count inputs refuse as UINT64_MAX (disjoint from all u32 results).
The adapter's explicit bit-count domain does not claim every
possible higher raw input would be intrinsic C UB after unsigned-int
narrowing; eight targeted original UB subprocess controls genuinely
report shift exponent out of range.

37,440 actual HIA calls match the independent copied-value model,
48,870 additionally evaluated actual original C across two profiles,
2,025 finite-adapter refusals. 6,589 actual LP64 defined rows used
bits above 32 and the original u32 return truncation. Eight compiled
semantic mutations detected; two malformed graphs refused without
output writes. Actual gate24 one object/four records/zero relocations,
exact loaded machine text checked. Raw 776/1,624/984/2,504,
conservative 6,448/8,992/7,072/11,632 all <=16,384. Actual protected
16 KiB host pthread replayed all 37,440 calls including refusal
values, with 4 KiB caller reserve and two guard faults. Full Linux
and production acceptance remain HOLD.

```sh
python3 -B tests/linux_integer_hash_copied_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
