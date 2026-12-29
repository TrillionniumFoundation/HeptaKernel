# Single-pass bounded ordinary copied-array closest scan

Two explicit numeric profile entries in the new source share a
single read-only scan:

* `native_linux_sched_supplied_closest_index_lp64_v3`
* `native_linux_sched_supplied_closest_index_ilp32_v2`

The previous v2 source and object remain pinned. Input/output ABI,
shape, length 1..256, signed i32 query, mode flags, ordered supplied
i32/u32 array, signed adjacent-sum guard and width-specific distance
contracts remain unchanged.

V2 validates every array element first, then scans again to select
the first original midpoint branch. This candidate freezes that first
result during the validation walk. It still visits and validates all
remaining elements: an early choice cannot mask a later unsorted pair
or overflowing signed adjacent sum. Once an index is frozen, subsequent
pairs cannot overwrite it, and no later original distance calculation
is evaluated. If no midpoint branch was selected, use the last
logical index exactly as before. The ILP32 selected signed-distance
overflow still refuses, and the original unsigned narrowed distance
comparison remains. No actual address, device, driver state or clock
is accessed; the index refers only to caller-supplied copied values.

7,770 rows compare both new profiles against the exact frozen prior
native object, independent integer models and actual original C
LP64 (7,770) / i386 ELF32 QEMU (7,766 defined, four signed-distance
overflow exclusions) in O0/O2/UB trap profiles. All 5,204 original
public array rows and every length 1..256 are included. There are
270 defined width divergences. Eleven adapter guards include five
cases where the logical first result occurs before an invalid tail.
Three compiled mutations catch overwriting the first choice, skipping
ordering validation, and narrowing the wrong distance profile.
Two cold new native images are identical.

The deterministic algorithmic count of value-load operations in
the fully admitted LP64 test domain changes from 555,050 in v2
to 369,410 in v3 (one decode per array element). This is a derived
source-level count, not measured execution time or a production
speed claim. The earlier source is retained for any subsequent
performance comparison. Physical i386 HIA and real kernel integration
remain HOLD.

```
python3 -B tests/test_linux_sched_supplied_closest_index_profiles_v3_native.py \
  --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
  --original PINNED_WHOLE_SOURCE_DIR --build NEW_BUILD
```
