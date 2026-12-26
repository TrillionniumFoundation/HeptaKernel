# File attribute flags on RAM inodes

The [file attribute provider](../src/disk_init_file_attr.inc.hepta)
extends [cachestat](disk-init-cachestat.md) with x86-64 file_getattr
(468) and file_setattr (469). It accepts AT_EMPTY_PATH with a null
pointer or an empty string on a live regular descriptor. A duplicate
descriptor sees the same NOATIME and NODUMP bits. An unlinked file
retains its flags while open. Reusing the inode starts with no flags.

Each inode owns one byte at task offsets 122744 and 122745. Only the
opt-in file provider gains a reset in create_reset. The accounting
provider decodes the 24-byte file_attr record and validates extra
bytes up to one page. Unknown flags are rejected. Read-only bits do
not become writable. The task lacks CAP_LINUX_IMMUTABLE. Other
filesystem-specific attributes are restricted. The profile handles
whole in-page buffers and does not emulate partial fault writes.
It stores the two flags as inode metadata. The RAM profile already
uses explicit timestamps and has no automatic backup service.
Named lookups, directory attributes, project quotas, extent hints,
the default build and full Linux acceptance remain outside this
profile.

The Linux references are [fs/file_attr.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/file_attr.c),
[include/linux/fileattr.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/fileattr.h)
and [mm/shmem.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/shmem.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_file_attr.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/file_attr
~~~

The [campaign](../tests/test_disk_init_file_attr.py) checks every
input and output offset for a 24-byte record and all low-byte flag
combinations. Its Linux child compares 346 calls on separate memfd
objects and their duplicates. New read-only case-fold flags in the
pinned source are covered by the HIA tests. PC and Q35 each verify
22 results including an unlink and memfd inode reuse, the full
user page and saved replay.
