# Linux block capacity and block-size validation — copied values

This candidate qualifies only the pure arithmetic of pinned Linux
`bdev_nr_bytes`, `sb_bdev_nr_blocks`, and `blk_validate_block_size`
from `include/linux/blkdev.h`, including the copied sector getter. No
real block device, filesystem, superblock, or kernel operation is used.

The 32-byte input contains four LE u64 fields: sector count, block-size
bits, proposed block-size bytes, and a comparison-profile selector
(0 = original no-THP 4 KiB compile profile, 1 = original THP 64 KiB
maximum compile profile). This selector is a host arithmetic test ABI,
not a kernel setting. Sector count must be <= INT64_MAX/512 so the
original signed `loff_t` left shift is defined. Block-size bits must
be 9..72 so the original u64 right shift is defined. The proposed
block size is an LP64 unsigned long bit pattern. The output (24 bytes)
contains three LE u64 fields: byte count, block count, and original
block-size-validation return value sign-extended to u64. Original
-EINVAL for a proposed block size is a normal computed result, distinct
from outer adapter invalid shape/domain (which returns -EINVAL as u64
and performs no output write). Valid buffers must be separated.

Complete original source identities are locked; the exact function and
macro excerpts execute with two GCC optimization levels and both
compile profiles. The C harness only models required scalar fields,
not actual object layouts. Native HIA, original C and independent
integer model must agree. Replay:

```sh
python tests/test_linux_blk_capacity_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The source directory contains the five pinned basenames. No actual
capacity query, mount, device change, filesystem action or production
integration is claimed.
