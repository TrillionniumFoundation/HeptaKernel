# Copied passive append and stream numerical observations

Standalone ordinary LP64 HIA candidate for the copied return values of
pinned Linux `queue_emulates_zone_append`,
`bdev_emulates_zone_append`, `bdev_max_zone_append_sectors` and
`bdev_max_write_streams`. No append, write stream, real partition,
atomic flag read, device or queue operation occurs.

ABI: 48 bytes little-endian: copied u32 feature word, Boolean zoned
compile-profile observation, u32 hardware append limit, u32 append
limit, u16 stream count, u8 already observed partition number; output
32 bytes (the two emulation booleans, copied append limit and stream
count observation, zero-extended). Wrong shape or width returns a
separate adapter -22 with no output writes.

The original emulation predicate requires both zoned build/feature and
zero hardware append limit. The reported append limit is independent of
that predicate; the copied stream result is zero for any nonzero copied
partition number. This does not establish permission to execute a real
append or stream write. The C fixture executes the pinned helpers in
both compile profiles and binds only the already-copied partition number
getter; no original live atomic-read operation is claimed or used.

Original C O0/O2/UBSan in both profiles, independent model and two cold
actual native builds agree, including all256 copied partition numbers,
65,536 low feature word values, and five compiled mutants with
shape/domain no-write controls.

    python tests/test_linux_blk_queue_append_v1_native.py --compiler /path/to/compiler --original /path/to/pinned/sources --build /path/to/build

This is passive copied numeric qualification only, not whole-Linux or
production device acceptance.
