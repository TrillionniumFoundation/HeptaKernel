# Exact heap shadow staging

`native_disk_init_brk_shadow` builds the private page-table candidate for the
bounded heap arena `[0x40008000, 0x40048000)`. Its input binds the existing
64-byte break state, the complete 128-byte plan, and the old and proposed
64-slot heap books. It preserves the original `brk` arithmetic by retaining
nine planner helpers, changing only their private function and call names.

This component does not allocate or zero a physical frame, change a hardware
page table, call Linux `brk`, or enable syscall 12. Its output is staging for
the future physical backend. A successful ordinary test is evidence about
buffer transformations only.

## Three owned roots

The released disjoint profile receives exactly six machine argument words:
`request:readbuf[1280]`, `reply:mutbuf[32]`, and `shadow:mutbuf[4096]`, returning
a full-width unsigned status. All roots must have complete, stable resident
allocations, be mutually disjoint, and remain separate from active frames.

| Request region | Offset | Bytes |
| --- | ---: | ---: |
| Original break state | 0 | 64 |
| Exact plan | 64 | 128 |
| Old heap book | 192 | 544 |
| Proposed heap book | 736 | 544 |

Shape refusal returns unsigned `-22`; state, plan, book, or transition refusal
returns unsigned `-5`. Both preserve every payload byte in all three roots.
Success returns zero, preserves the entire request, writes all 32 reply bytes,
and writes all 4,096 private shadow bytes. The reply words are zero status,
planned result break, first changed heap slot, and changed page count. An
empty span has first slot and page count zero.

## Exact transition

The state must satisfy the unchanged planner rules and bind its minimum and
arena start to `0x40008000`, with arena end `0x40048000`. The resource byte
ceiling remains part of the state. The checker recomputes and compares all
16 plan words before reading proposed transition contents as authority.

Each book retains `HKVM0001`, version 1, a nonzero generation, count 64, and
64 physical frame words. Frames occupy exactly the contiguous heap prefix
described by the corresponding aligned break; every later slot is zero.
Every live frame is page aligned, lies in the original physical interval
`[0xc01000, 0x4000000)`, and is unique within that book. These scalar checks
do not establish allocator ownership.

For a page-changing plan the new book generation is exactly old generation
plus one, with exhaustion refused. For an empty page span it is unchanged.
Every slot outside the exact changed span must retain its original physical
word. Growth changes empty slots to nonzero frames; shrink changes occupied
slots to zero. Query, same-page change, and planned refusal retain the book.

The output has physical frame address plus `PRESENT|WRITE|USER|NX` at table
entries 8 through 71 for live heap slots. All other entries are zero.
**This is a heap-only staging table, not a complete initial user table.**
It must never replace user PDE 0 directly: that would omit the existing code,
stack and data mappings. The planned heap publisher preserves those original
entries and consumes only the authenticated changed heap span.

## Backend composition requirements

The original anonymous window stays `[0x40200000, 0x40240000)`. Its independent
64-slot book remains intact. The combined owner must authenticate both books
against one official PMM metadata state and the original six-frame claim.
Its 128 logical slots do not increase the physical pool or guarantee 128 free
frames. Old six-plus-mmap-only ownership checks cannot remain in any PMM
consumer once heap allocation is activated.

The backend must allocate and zero every grown frame, authenticate both staged
books and the exact free count, build this candidate, validate actual current
PTEs, publish the exact span and reload the same CR3, and only then make the
logical break and official owner state visible. Nonzero backend status keeps
the old official state. Publication must have no ordinary refusal after its
first hardware write. Exclusive, nonreentrant ownership is required across
the whole transaction.

The current proposal uses the inactive anonymous table as private staging,
leaves the active anonymous table and its generation unchanged for a heap
transaction, and preserves the original PT0 pointer. That publication mode
still needs its own native binding, physical execution, interleaved mmap and
usercopy qualification, and complete syscall-stack proof.

## Build and ordinary campaign

```sh
python3 -B tests/disk_init_brk_shadow_build_support.py \
  --core-compiler build/core/native-compiler \
  --disjoint-compiler-dir build/disjoint \
  --output build/disk-init-brk-shadow

python3 -B tests/test_disk_init_brk_shadow.py \
  --native-report build/disk-init-brk-shadow/report.json \
  --output build/disk-init-brk-shadow-host
```

The component builder uses two identical empty-PATH compilations, the unchanged
native prelink gate, full native-text binding and the existing stack analyzer.
Its required stack is standalone evidence; the complete composed caller must
include the combined owner, physical backend and every return address before
any runtime stack qualification. Full Linux acceptance remains `HOLD`.
