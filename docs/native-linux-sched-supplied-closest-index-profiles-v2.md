# Common bounded copied-array scan with explicit original LP64/ILP32

The source `linux_sched_supplied_closest_index_profiles_v2.hepta`
extends the already-qualified standalone LP64 whole-array scan to two
explicit profile entries sharing one internal array decode, validation,
search and midpoint path:

* `native_linux_sched_supplied_closest_index_lp64_v2(readbuf,i64,u64)`
* `native_linux_sched_supplied_closest_index_ilp32_v1(readbuf,i64,u64)`

Both preserve the prior returned index or adapter -22, signed i32 query,
four integer-array mode choices and 1..256 copied elements. The previous
LP64 v1 file and object remain frozen. Any future route can choose
explicit width; there is no implicit runtime kernel profile detection
or actual system state.

The original midpoint expression is evaluated in the element type, so
signed i32 adjacent sums must fit and unsigned u32 adjacent sums wrap
before division in either width. This common prior guard remains.
For LP64, the distance expressions use long signed width and can
represent all admitted i32 query versus i32/u32 element differences.
For ILP32 signed elements, the selected pair's actual distance
subtractions must fit signed long: reject if either would overflow,
and do that check only at the original comparison branch. For ILP32
unsigned elements, the original ordinary C conversions give modulo-32
unsigned subtraction and assignment to signed long in the actual GCC
profile; preserve that signed narrowing before the comparison.

Example: for the copied u32 array (0, 0xffffffff), query 0, ascending,
the original LP64 returns index 0; the original i386 returns index 1
because the right distance narrows to signed -1. This is preserved
original profile behavior, not a math normalization. For signed
(0,1), query INT_MIN, LP64 returns 0 but original ILP32's right
subtraction overflows; the explicit ILP32 profile refuses instead.

Actual original LP64 ELF64 and i386 ELF32 QEMU compare 8,283 supplied
rows under O0/O2/UB trap, including all 5,204 public cases and every
array length. The 8,196 original-C-defined i386 rows match the new
explicit profile, with 534 distinct original width results versus
LP64. The 87 original ILP32 signed-distance-UB cases are excluded
before the C call and are exact native adapter refusals. The separate
signed-distance UB witness actually traps on i386 and returns 0 on
LP64. All 8,283 LP64 rows also match the independently rebuilt frozen
old v1 native object, original C, and new v2 output. Eleven shared
guards and three compiled profile-specific mutants detect scope
regressions. Two cold new HIA objects and linked images are byte equal.

This is a native x86-64 ordinary ILP32 wire arithmetic candidate,
not native i386 HIA or proof of full kernel/toolchain/driver integration.
No actual device, timer, process or kernel state is involved.

```
python3 -B tests/test_linux_sched_supplied_closest_index_profiles_v2_native.py \
  --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
  --original PINNED_WHOLE_SOURCE_DIR --build NEW_BUILD
```
