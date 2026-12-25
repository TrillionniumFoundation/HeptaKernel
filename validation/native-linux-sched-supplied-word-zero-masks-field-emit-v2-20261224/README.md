# Ordinary word mask numerical projection — grouped emission, strict PASS

The original five numerical result fields are unchanged. Source is
byte-identical through the original width, mode, output-size,
raw arithmetic, selected endian macro formula, and index result
calculation. The previous direct serialization selected a field and
computed its byte shift on each of 40 writes. This alternative emits
each of the already-computed five values in sequence, eight low-byte
stores per value with a fixed right shift after each store. Store
positions, exact count, order and prior validation remain unchanged.
No real text or memory scanning, actual address inputs, policy or
security use; the input is one anonymous uint32/64 numerical value.

Strict gate checked first for both independently cold-linked new
objects and the existing strict old candidate, before any invocation.
The unchanged decoder gives SP4032 / 16216 engineering bytes
(two identical images, 168 byte margin), compared to previous
SP3584 / 14872. The previous unqualified original graph was never
executed. The stricter existing result remains intact.

89,004 full historical rows (LE/BE formulas for 32-bit/64-bit),
all four historical transcript hashes match, 178,008 new native and
89,004 previously strict native value calls, plus 267,012 fresh
original C rows in 12 configurations (four profiles x O0/O2/UBSan).
i386 actually runs through pinned QEMU; big-endian formula is a
preprocessor profile, not actual big-endian hardware. 14 mode/width
and 20 shape no-write rejections pass. Both compiled output semantic
mutants first pass strict then fail actual value comparison. Two
actual 16KiB stack guards each retain 4KiB live caller reserve,
37 calls and two guard faults.

Common caller cost on the **complete LP64 original corpus**, 59,618
rows across both formula profiles; true i386 correctness is separate
since i386 emulation versus native x86-64 is not a like-for-like timing
comparison. 16 fresh ABBA/BAAB processes, 3,815,552 actual checked
calls. Old strict HIA vs new hot medians 967.12 / 575.16 ns/call,
about 1.68 times faster (40.5% lower). Original C vs new
19.89 / 542.52 ns/call, new still about 27.3 times slower. C assumes
the original legal domain and HIA retains complete preflight;
the same caller checks all results and surrounding output bytes.
First pass fresh process is not a physical cache flush.
No production or deployment promotion.

Replay the strict-first numerical test and then (only on PASS) cost:
```
python3 tests/test_linux_sched_supplied_word_zero_masks_field_emit_v2.py \
  --compiler <pinned-compiler> --qemu-i386 <pinned-qemu> \
  --source-bundle <pinned-bundle> --build <empty-dir>
python3 tests/benchmark_linux_sched_supplied_word_zero_masks_field_emit_v2.py \
  --build <same-build-dir>
```
