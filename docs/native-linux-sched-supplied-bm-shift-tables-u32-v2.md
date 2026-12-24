# Anonymous numeric shift table: full u32 boundary at 256

The new candidate `native_linux_sched_supplied_bm_shift_tables_u32_v2`
extends only the finite supplied-pattern table domain to 1..256 bytes.
Output remains 256+length little-endian u32 numerical values, exact
disjoint copied views, status 0 or adapter -22 without write. Flags
remain strictly 0 or 2; original numeric table algorithm and canonical
ctype provider remain unchanged. No matcher, actual filtering or
network/logging route is implemented, used, or optimized.

At length 256, original default shifts can equal 256 rather than a
single-byte value. The new writer encodes all four bytes of each
original u32 value explicitly. The prior 64-byte candidate's source,
object, output domain, no-write caps and receipt retain their exact
historical identities. It is not silently widened or routed to this
new entry.

All 5,094 previous complete table rows reproduce exactly in the new
and old native implementations; another 468 expanded-length rows
cover every length 65..256 (all rejected without writes by the
previous entry). In 5,562 total rows against original C and the
independent anonymous slice model, 1,572,864 numeric table entries
match, including 3,730 values equal to 255 and 3,743 equal to 256.
All six original C ELF64 and actual ELF32 QEMU O0/O2/UB trap
profile outputs agree byte-for-byte. Only the local copied test array
capacity is expanded; the extracted original preprocessing bodies
and original ctype provider are unchanged.

Ten invalid flag/view controls preserve bytes, three compiled mutants
demonstrate the second-byte truncation failure, old cap and bad
good-table initializer, and real missing/wrong ctype provider
controls and two cold/positive-reverse link comparisons are retained.
No actual matching input, matcher, registry, filter or callback
is created or used. The new entry's finite 256-byte cap is not a
claim of native unbounded table support, physical i386 HIA or any
production/default adoption.

```
python3 -B tests/test_linux_sched_supplied_bm_shift_tables_u32_v2_native.py \
 --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
 --original PINNED_WHOLE_SOURCE_DIR --provider-root PINNED_PROVIDER_DIR \
 --build NEW_BUILD
```
