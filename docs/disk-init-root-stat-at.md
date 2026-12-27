# Descriptor metadata on the RAM root

The optional root_stat_at profile resolves newfstatat and statx requests
with AT_EMPTY_PATH on open root directories. This covers O_DIRECTORY
handles, O_PATH references, open_tree and open_tree_attr. The empty name
can be a null pointer or a pointer to a NUL byte, including the last byte
of the user page. Both operations report directory inode 11 with two
links, mode 040755 and a fixed size of 96 bytes, matching fstat.

The [HIA guard and emitter](../src/disk_init_root_stat_at.inc.hepta)
recognize the backing identity through the descriptor graph, including
duplicated descriptors. Nonempty mapped names and other object kinds use
the preceding dispatch logic. As on the Linux reference, a valid
AT_EMPTY_PATH lookup bypasses unrelated pathname flags. The statx
reserved mask bit and conflicting synchronization flags still return
EINVAL. Both emitters check the entire destination before writing.
The RAM profile supports the basic statx fields, with fixed zero times
and no mount or backing store synchronization.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_root_stat_at.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/root-stat-at
python3 -I -S -B tests/check_disk_init_directory_stack.py build/root-stat-at/guest.elf
~~~

The [tests](../tests/test_disk_init_root_stat_at.py) compare raw Linux
calls in a private directory with metadata observed through fstat on
the same descriptor. Device, inode, owner and storage values vary by
filesystem and are checked against each environment's own record.
Hosted tests verify the frame, complete user page and context, including
aliases between the name and result and each one-byte overflow boundary.
The PC and Q35 workloads duplicate a path descriptor, close the original,
then read both record formats through the retained descriptor.
