# Linux copied MSDOS partition-record numeric accessors

This ordinary native HIA candidate qualifies only the pure copied-memory
results of `start_sect`, `nr_sects` and `is_extended_partition`
from pinned `block/partitions/msdos.c`. It neither reads a disk nor
modifies a partition, mounts a filesystem, executes a parser on a live
image, or accesses a device.

Input is exactly sixteen copied bytes of the synthetic MSDOS record.
Output is three LE u64 fields (24 bytes): little-endian starting sector,
sector count (both zero-extended u32), and numeric extended-partition
predicate (0/1). The exact original three type values 5, 15, and 133
are retained. Invalid outer shape returns u64 -EINVAL without writing.
Valid buffers must be separate.

The original C packed-record layout, type enum, unaligned little-endian
read function and VDSO memcpy helper body are source-locked. C uses
minimal host scalar typedef/adapters for the exact helper and layout
offset static checks. The independent Python model and actual HIA
native ELF compare all 256 possible type bytes, extreme numeric values,
random copied records and all eight tested alignment skews.

Replay:

```sh
python tests/test_linux_blk_msdos_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --build /path/to/empty-build \
 --original /path/to/pinned-source-files
```

The source directory contains the four source basenames given in the
lock. Because two upstream files have basename unaligned.h, use
`unaligned.h` for include/linux/unaligned.h and
`vdso_unaligned.h` for include/vdso/unaligned.h, as explicitly
bound by the lock. No actual device or production parser is asserted.
