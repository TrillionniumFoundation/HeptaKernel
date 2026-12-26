# O_TMPFILE on the disk-init RAM filesystem

The [temporary file extension](../src/disk_init_tmpfile.inc.hepta)
adds O_TMPFILE to open (2), openat (257) and openat2 (437). A temporary
file starts with zero links and no user-visible name. It uses the
[anonymous allocator](disk-init-memfd.md), descriptor graph and
4096-byte extent of a free detached inode. The last close releases
the allocation for reuse. Named files, anonymous memory files and
temporary files share the same two-inode capacity.

## Opening a temporary file

The [Linux open flag checks](https://github.com/torvalds/linux/blob/v6.18/fs/open.c)
require the directory bit and write access. The profile accepts
O_WRONLY and O_RDWR with optional O_CLOEXEC, O_APPEND, O_EXCL,
O_LARGEFILE and O_TRUNC. An incompatible O_CREAT returns EINVAL.
openat2 also checks mode, structure size, tail bytes, scope and caching.
The resolver accepts the working root or a live single-component
directory. A regular-file target returns ENOTDIR. A child directory
must have owner write and search permission. The task umask applies
to the new file. An open descriptor retains the access it requested
even when the resulting mode denies subsequent access by name.

A temporary file uses the O_TMPFILE value in the existing per-inode
anonymous-state word, distinct from both memfd seal states. F_GETFL
reports O_TMPFILE on every alias, together with access and the current
append flag. F_GET_SEALS returns EINVAL. Closing or replacing a
descriptor reuses the same retirement path as memfd. The profile
does not implement linkat publication, multiple directory levels,
ACLs or a persistent temporary filesystem. Default boot is unchanged.

## Verification

~~~sh
python3 -I -S -B tests/test_disk_init_tmpfile.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/tmpfile
~~~

The [campaign](../tests/test_disk_init_tmpfile.py) requires x86-64
Linux with O_TMPFILE and openat2 support in the temporary directory.
It compares complete guarded frames, all umasks, directory access and
flag errors. The Linux child checks zero links, mode, flags and a
successful write without directory entries. PC and Q35 exercise
aliases, F_SETFL, I/O, child directory removal, close_range, memfd
reuse and named recreation. The cumulative file helper accepts mknod,
memfd and tmpfile as optional stages. It retains the original
openat2 expectation before temporary file support.
