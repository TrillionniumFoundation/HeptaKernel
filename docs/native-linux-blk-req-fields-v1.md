# Linux copied request numeric accessors

This ordinary LP64 native HIA candidate qualifies the copied scalar
outputs of pinned Linux `req_op`, `blk_rq_pos`, `blk_rq_bytes`,
`blk_rq_has_data`, `blk_rq_sectors`, `blk_rq_stats_sectors`,
`blk_rq_payload_bytes`, `blk_rq_nr_phys_segments`, and
`blk_rq_nr_discard_segments` from `include/linux/blk-mq.h`.
It does not inspect or operate any real request, I/O scheduler,
device, driver, or kernel object.

Input is seven LE u64 fields (56 bytes): sector position, byte length,
operation flag bit pattern, request flag bit pattern, special vector
length, physical segment count, stats-sector count. The four middle
byte/flag/length fields fit u32; the two counts fit u16. Output is nine
LE u64 values (72 bytes): position, byte length, masked operation,
sector count, boolean data predicate, payload byte count, physical
segment count, discard segment count, stats count. The exact pinned
operation enum and special payload flag bit are included in the C
reference. The candidate preserves nonzero dataless request classification,
special payload overriding length and physical-segment count, and
ordinary discard-segment floor. Invalid shape or width returns u64
-EINVAL with no output write; valid buffers must be separate.

The C reference uses exact original selected function and enum/macro
bodies with minimal scalar field adapters. It is not a claim of actual
kernel structure layout. The independent Python model and two GCC
optimization levels compare real native HIA ELF output and compiled
semantic negative controls. Replay:

```sh
python tests/test_linux_blk_req_fields_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The original directory contains the two source-locked basenames.
No live request or production integration is claimed.
