# Descriptor identity and creation queries

The [descriptor query profile](../src/disk_init_fd_queries.inc.hepta)
implements two [Linux fcntl queries](https://github.com/torvalds/linux/blob/v6.18/fs/fcntl.c)
on top of [nonblocking open](disk-init-nonblock-open.md).

F_DUPFD_QUERY takes the low 32 bits of the target descriptor argument,
checks both entries and compares their open file description IDs. A
duplicate gives one. Independent opens of the same inode give zero.
An invalid or closed descriptor gives EBADF.

F_CREATED_QUERY follows the original open file description. The eight
words at [122240, 122304) mark successful named creations through open,
creat, openat and openat2. An O_CREAT open of an existing file has a
clear bit. Anonymous temporary files, memfd and ordinary opens also
start clear. Unlink leaves the marker intact. The final close,
replacement or close_range clears it before reuse.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_fd_queries.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/fd-queries
~~~

The [campaign](../tests/test_disk_init_fd_queries.py) checks guarded
frames, descriptor pairs, malformed state, creation and lifetime.
Its Linux comparison requires a kernel supporting both commands. The
PC and Q35 workload checks reuse after close, dup2, temporary-file
publication and unlink. Cumulative tests scope creation markers to
profiles with these queries. For a direct comparison of an extended
provider, the file_create and nonblock_open Linux children take
`--linux-child-created` followed by the provider library path.

Only the existing bounded RAM file graph is covered. The default
image and full Linux acceptance remain unchanged.
