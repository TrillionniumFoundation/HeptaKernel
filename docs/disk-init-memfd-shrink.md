# Shrink seals and descriptor resizing

The [shrink seal profile](../src/disk_init_memfd_shrink.inc.hepta)
adds F_SEAL_SHRINK to the [metadata route](disk-init-metadata-route.md)
image. The F_ADD_SEALS and F_GET_SEALS commands share the inode marker
across duplicates. A write-capable memfd with F_SEAL_SHRINK can keep
its current size or grow. A smaller ftruncate request fails with EPERM.
F_SEAL_SEAL prevents further additions, including no-op additions.
The size check follows [Linux shmem](https://github.com/torvalds/linux/blob/v6.18/mm/shmem.c).

The two words in [119592, 119608) encode one plus the seal mask for
memfd handles. Named and temporary files retain their existing tags.
The last close clears the marker. Anonymous memfd handles still cannot
be published through linkat.

This profile routes ftruncate through the same resize operation as
pathname truncate after validating the descriptor and its access mode.
The 4 KiB file limit, zero fill, generation checks and executable pin
checks remain in force. Open file positions do not change. Seals for
growth, writes and execution are outside this profile. The default
image and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_memfd_shrink.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/memfd-shrink
~~~

The [campaign](../tests/test_disk_init_memfd_shrink.py) compares both
inode slots, full frame and memory snapshots, alias behavior, failed
updates, generation saturation and Linux memfd results. The PC and Q35
workload exercises sealed shrink refusal, extension, alias closure,
named-file reuse and data preservation. Earlier memfd expectations
remain enabled for images without shrink seals.
