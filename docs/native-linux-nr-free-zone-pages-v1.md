# Native immutable Linux zonelist capacity aggregate

This independent HIA implementation is tied to Linux 7.3.4 commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It implements
`nr_free_zone_pages(offset)` over a copied, ordered zonelist, not a
live zone or CPU lookup. The original C fixture contains the actual
original aggregate, zoneref/zonelist layouts, exact index accessors,
first/next iterators and `__next_zones_zonelist` null-nodemask branch,
including the original NULL/zero-index sentinel assignment. Two
separately compiled configurations use the original enum: minimum
NORMAL/MOVABLE (2 types) and DMA/DMA32/NORMAL/MOVABLE/DEVICE (5 types).
No original GFP zone conversion, live topology, allocator selection,
zone state, physical page, flag or production path is modified.

The readbuf snapshot is little-endian u64 words. Header: mode (0 result,
1 validity status), configured zone types (2 or 5), highest offset
(integer below types), count (1 through 129). Exactly count 40-byte
records follow: present (0/1), zone index, managed pages, high watermark
and boost. The adapter validates active records before the first
sentinel. When present=0 the index must be zero as in the original
zonelist builder; remaining fields and subsequent capacity rows are
not consumed. A missing sentinel, malformed active record, count,
type, offset, mode or length is refused. The 128 active-record bound
is an explicit fixture capacity, not the maximum of a real kernel.

For each eligible active zone (index<=offset), high+boost wraps u64
as in the original, the contribution is managed-high only if managed
is strictly greater, and the sum wraps u64. A result of UINT64_MAX is
legitimate; mode 1 returns 1 for a valid snapshot, UINT64_MAX for
refusal, separating validity from that value. The independent Python
model uses wide integers and explicit wrap.

Run:
```sh
python3 -I -S -B tests/linux_nr_free_zone_pages_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Measured evidence](evidence/native-linux-nr-free-zone-pages-v1.json):
three complete original source blobs and 18 exact excerpts; actual
native gate24 admitted one object, one ABI record and zero relocations.
12,600 HIA calls matched 5,360 original minimal-zone C, 7,114 original
five-zone C and 126 adapter-only refusals. The original C fixture
uses the original local iterator and original aggregate, not a
reimplemented summation. Fourteen actual guarded mappings include
two deliberate inaccessible trailing-page probes after a valid
sentinel, showing the native iterator did not consume the trailing
capacity. Nine compiled admitted semantic mutants were detected and
two malformed graph cases refused with untouched output.

A real 16KiB protected host pthread independently replayed all 12,600
cases, verified a retained 4KiB caller reserve and two actual guard
faults. Raw stack 3880 and conservative 15760 bytes pass the original
16384-byte bound, leaving 624 bytes under that bound. This is not
a claim of real kernel/IRQ calling-chain qualification or production
adoption.
