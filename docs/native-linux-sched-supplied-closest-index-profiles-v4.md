# Dedicated tail validation after ordinary closest-array choice

Maintain the one-element-per-visit design of v3 but separate phases:
before the first midpoint decision, validate and search; after the
first choice, use a dedicated numeric tail validation loop with
precomputed direction and signedness. This eliminates the repeated
pending-result test from that tail, not any original-domain or
adapter validation. The selected copied-array index is propagated
unchanged; even a late invalid pair still returns -22. This is an
ordinary copied numeric buffer, never a real device or driver state.

Two explicit entries preserve both previously qualified numeric
widths and shapes, with no implicit system detection:
`native_linux_sched_supplied_closest_index_lp64_v4` and
`native_linux_sched_supplied_closest_index_ilp32_v3`.

The v3 native object remains frozen. All 7,770 same corpus rows
replay exactly against that object, both new ordinary native objects,
independent integer references and fresh original C LP64 / ELF32
QEMU i386 O0/O2/UB trap builds. All original C/source-run outputs
and the full comparison transcript equal v3. The i386 profile has
7,766 original-defined rows, four adapter overflow refusals, and
270 legitimate width differences. All 5,204 public array cases
and lengths 1..256 pass. Eleven guards include five early-result/
late-invalid conditions; four genuinely compiled mutants catch
overwriting the frozen index in tail, skipped tail ordering or sum
guard, and changed unsigned-distance narrowing.

The derived value-load count stays 369,410 on that LP64 corpus.
The intended gain targets unnecessary post-choice conditional work,
not further memory-load elimination. This qualification establishes
functional parity, not measured performance or a default promotion.
The prior negative early-query v3 benchmark remains preserved.
Physical i386 HIA and actual kernel integration remain HOLD.

```
python3 -B tests/test_linux_sched_supplied_closest_index_profiles_v4_native.py \
  --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
  --original PINNED_WHOLE_SOURCE_DIR --build NEW_BUILD
```
