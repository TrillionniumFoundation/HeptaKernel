# Linux block zone arithmetic — copied values

This ordinary LP64 native HIA candidate covers the pure copied scalar
calculations of pinned Linux `disk_zone_no`, `disk_zone_capacity`,
and `bio_straddles_zones` (including their pure field/geometry
dependencies). It uses the `CONFIG_BLK_DEV_ZONED=1` C compilation
profile with both zoned feature disabled and enabled. It does not
implement real zones, manage a disk, issue commands, submit I/O or touch
kernel/device state.

Input is seven little-endian u64 fields (56 bytes): sector offset,
chunk sectors, total disk capacity, zone capacity, last zone capacity,
BIO byte size, and normalized zoned feature value (0 or 1).
Chunk sectors, the two zone capacity values, and BIO byte size must fit
u32. Chunk zero is allowed only when the zoned feature is inactive, so
no undefined logarithm is evaluated. The three result LE u64 fields
(24 bytes) are zone number (u32 narrowing preserved), selected capacity,
and whether the scalar BIO range straddles different u32 zone numbers
(0/1). The copied capacity expression is tested independently even for
synthetic tuples with feature disabled, not an assertion it is normally
called on a nonzoned device. The model preserves original u64 wrap in
capacity and endpoint arithmetic, and exact integer-floor log for
nonzero chunk sizes. The adapter rejects invalid record shape or domain
with u64 -EINVAL and no write; buffers must be valid and separated.

The fixture pins exact upstream function/macro bodies from
`include/linux/blkdev.h` and `include/linux/bio.h`; minimal host C
structure adapters are used only to execute the original arithmetic,
not as kernel layout claims. Two GCC optimization profiles and an
independent Python model compare with actual native HIA ELF.
Replay:

```sh
python tests/test_linux_blk_zone_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The original directory holds the two pinned source basenames. This
gate remains arithmetic-only, with no production integration.
