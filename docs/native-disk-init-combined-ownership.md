# Combined anonymous and heap ownership

`native_disk_init_combined_ownership` is an ordinary, read-only HIA validator.
It reconciles one official PMM state with the six retained initial frames and
both dynamic owner books. It allocates no physical pages, publishes no page
table, and performs no privileged operation.

## One physical pool, two logical books

| Root or region | Bytes | Meaning |
| --- | ---: | --- |
| `pool:readbuf` | 12288 | Original admitted PMM pool and pristine geometry |
| `claim:readbuf` | 12288 | Original six-frame claim, stage and receipts |
| `combined_owner:readbuf` | 5184 | One metadata area and both books |
| Combined offset 0 | 4096 | Official PMM metadata capacity, including zero tail |
| Combined offset 4096 | 544 | Existing mmap book, all 64 slots retained |
| Combined offset 4640 | 544 | Heap book with another 64 logical slots |

Both books keep the existing `HKVM0001` format: version 1, a nonzero independent
generation, count 64, and 64 physical-frame values. A zero entry is unused.
The interface uses three read-only buffers, represented by six machine words,
and returns u64: zero for exact agreement, -22 for invalid public shapes or
books, and -5 for metadata/ownership disagreement.

The 128 logical slots do not add physical capacity. Original admitted arena
geometry remains authoritative, within the unchanged policy interval
`[0xc01000, 0x4000000)` and with 4096-byte pages. For example, a supplied pool
of 128 physical pages can support at most 122 dynamic owners after the six
retained claims. A larger logical book cannot manufacture a 123rd free page
in that pool. A pool admitted originally with at least 134 pages can support
all 128 dynamic slots without changing the physical allocation policy.

## Exact occupied-set invariant

The validator retains the original pool, metadata, original-claim and arena
geometry checks. It checks both book headers and all 128 logical entries,
including duplicate physical frames across the two books. It then establishes:

`occupied PMM pages = six retained initial frames ∪ mmap frames ∪ heap frames`

Every nonzero book frame must belong to an original arena and have its bit set
in the official bitmap. All book frames are unique and disjoint from the six
initial frames. Per-arena free counts must agree with exactly those owners,
and the unused official metadata capacity must remain zero. Together with
the bitmap's own cardinality check, this excludes both omitted owners and
extra occupied pages. It also prevents an unchecked second heap ledger.

The two book generations need not be equal: a heap operation may advance the
heap generation while preserving mmap, and vice versa. The validator checks
coherent ownership, not operation ordering or first-fit selection.

## Reuse and publication obligations

The author derives HIA from the original anonymous ownership author and
changes six functions: root extent, both-book admission, logical owner lookup,
owner enumeration, retained-owner separation and owner counting. Eleven
function bodies remain text-identical at the authoring level, including the
original metadata parser, pool and claim headers, geometry comparison and
per-arena count equations. The ABI records their hashes and the exact
unchanged original HIA source hash. Python authors HIA source; the pinned
native views compiler generates machine code.

The agreed coordinator placement keeps the existing mmap data in place:
live metadata starts at anonymous context offset 4096, mmap book at 8192 and
heap book at 8736. Staged metadata starts at 12288, mmap book at 16384 and heap
book at 16928. Each validator view spans 5184 bytes. These are integration
requirements; this standalone component does not qualify the coordinator.

The caller must supply genuine immutable pool/claim outputs and stable,
exclusively owned resident roots. Numeric consistency cannot establish the
origin of a firmware map or claim receipt. A coordinator must commit the
official metadata and both books as one coherent state. This guard has no
write capability and cannot perform that publication itself.

## Allocated-buffer qualification

```bash
python3 tests/test_disk_init_combined_ownership.py \
  --core-compiler /path/to/qualified/native-compiler \
  --views-compiler-dir /path/to/qualified/views-compiler \
  --output /path/to/new/combined-owner-check
```

The test compiles the original HIA twice, binds the complete resulting object,
admits a one-object graph, and calls only that ordinary read-only function.
All inputs are fully allocated host buffers with canaries. Physical page
numbers remain numeric data and are never dereferenced.

An independent set-based model reconstructs every official metadata byte.
The existing mmap-only dataset is replayed with an empty heap book, preserving
its 64-slot behavior. Additional checks cover every combined logical slot,
cross-book collisions, retained-frame collisions, physical exhaustion before
logical exhaustion, multiple arenas and mixed metadata/book publication cuts.
Authored lifetime snapshots alternate between mmap and heap; they are not
allocator calls or physical-memory operations. All three roots must remain
byte-identical on every native return.

Qualification is component-only. Runtime integration, syscalls, physical
allocation or freeing, live page-table publication, privileged instructions
and guest execution receive no credit here. Full Linux acceptance remains
HOLD.
