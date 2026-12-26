# Unlink and open file lifetime in disk-init

The [HIA provider](../src/disk_init_file_lifetime.inc.hepta) adds unlink
(87), unlinkat (263) without AT_REMOVEDIR, and ordinary replacement
through rename, renameat and renameat2. Directory removal still follows
the [directory profile](disk-init-directories.md). The new profile
extends [file rename](disk-init-file-rename.md) without changing the
context or VFS graph layouts.

Each of the two mandatory RAM namespace rows retains its inode number.
A detached row carries a reserved one-dot or two-dot spelling according
to its slot. The single-component parsers already exclude both spellings
from file lookup, including the staged opener and metadata providers.
Each valid row therefore stays structurally distinct when both files
have been unlinked. Detached rows do not consume directory slots.

A replacement validates both rows, graph, executable pin and modes before
changing the names. Within the single-task syscall, the destination loses
its name and the source acquires that name. Existing descriptors keep the
original inode, access rights, shared offsets, data and mode. Both link
counts derive from namespace membership. The regular-file stat and statx
paths report zero links for an unlinked inode still held by a descriptor,
including fstat through staged usercopy. The final close releases the open
description in the existing lifecycle provider.

This profile has two RAM file slots with one name per file. It does not
allocate new inodes or reuse detached storage, support hard links,
traverse arbitrary directory trees or persist changes to disk. Concurrent
namespace updates remain outside the single-task runtime. The default
image and whole-kernel qualification remain unchanged.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_file_lifetime.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/file-lifetime
```

The [test](../tests/test_disk_init_file_lifetime.py) compares saved frames,
the full graph, context, page and canaries for both possible source slots
and all name lengths from 1 through 31. The Linux child checks names,
link counts, inode identity and retained data after each supported
operation. PC and Q35 open both files, retain aliases across replacement
and unlink, observe zero link counts, then exercise reads, writes, chmod,
ftruncate and directory creation with a released name.
