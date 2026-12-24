# Linux copied operation flag classifications

This ordinary native HIA candidate qualifies eight pure scalar results:
`bio_op`, `op_is_write`, `op_is_flush`, `op_is_sync`,
`op_is_discard`, `op_is_zone_mgmt`, `op_stat_group`, and
`blk_op_is_passthrough`, with pinned operation and request flag
enum/macro definitions. These are copied numeric predicates only.
The candidate does not apply a flag/classification to an actual
request, execute a flush, invoke a passthrough handler, perform zone
management, or interact with any device.

Input is one LE u64 opf bit pattern (must fit u32). Output is eight LE
u64 values (64 bytes) in the order listed above, booleans represented
as 0/1. Invalid outer shape or width returns -EINVAL as u64 and leaves
output untouched. Buffers must be valid and separate. In particular,
reads are synchronous even without explicit sync/flush flags, and the
zone-management predicate does not include zone append.

Exact pinned functions and enum/macros compile at GCC O0/O2 with minimal
scalar fixture fields. The independent Python bit and enum classification
model compares actual native HIA objects over every 8-bit operation
encoding, all sync/FUA/PREFLUSH combinations, unrelated flags, and
random u32 patterns. Compiled semantic mutations verify distinct
numeric branches. Replay:

```sh
python tests/test_linux_blk_op_flags_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

Two full original source basenames are required. No live I/O or
production integration is asserted.
