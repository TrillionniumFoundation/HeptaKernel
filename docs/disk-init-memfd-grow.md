# Growth seals on RAM-backed memfd handles

The [growth seal profile](../src/disk_init_memfd_grow.inc.hepta)
extends [write seals](disk-init-memfd-write.md) with F_SEAL_GROW.
The original immutable seal and shrink and write seals still compose.
When growth is sealed, a file can shrink unless F_SEAL_SHRINK also
applies. Any subsequent growth check uses the new size.

The guard checks the effective output offset for scalar and vector
writes, including the shared cursor, persistent append, RWF_APPEND
and RWF_NOAPPEND. A write may end exactly at EOF. Crossing EOF fails
with EPERM. For sendfile and copy_file_range the available input limits
the output length. An explicit transfer offset is read without
publishing an update. Preallocation beyond EOF is also refused with
KEEP_SIZE. These rules follow the [Linux shmem implementation](https://github.com/torvalds/linux/blob/v6.18/mm/shmem.c).

This profile retains the 4 KiB RAM-file limit. Unreadable or multi-page
vector tables with a nonzero count are conservatively treated as over
capacity for a growth-sealed file. Malformed-input error precedence,
partial payload faults and execution seals are outside this profile.
The default image and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_memfd_grow.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/memfd-grow
~~~

The [campaign](../tests/test_disk_init_memfd_grow.py) checks the
read-only guard on both sides of EOF and the complete frame for
denied updates. Linux comparisons cover independent offsets, aliases,
allocation, transfer and resize. PC and Q35 verify actual data after
allowed writes, failed extensions, append overrides and close/reuse.
