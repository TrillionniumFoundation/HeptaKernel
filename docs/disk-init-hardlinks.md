# Hard links in the two-row RAM namespace

The [hard link extension](../src/disk_init_hardlinks.inc.hepta) supports
x86-64 link (86) and linkat (265) with ordinary source and target names.
It also allows AT_EMPTY_PATH to name an already linked file through a
live descriptor. The earlier [O_TMPFILE publication](disk-init-linkat.md)
and its restrictions on anonymous files remain in force.

The destination must be absent. The source must be a regular file.
The flat namespace accepts single components with an optional leading
slash, AT_FDCWD and AT_SYMLINK_FOLLOW. Nested paths and symlink
resolution are outside the profile. The
[Linux linkat implementation](https://github.com/torvalds/linux/blob/v6.18/fs/namei.c)
provides the comparison point for the host tests.

## Storage and identity

A new link uses the other row only when its former inode is detached,
unreferenced, unpinned and eligible for reuse. Without a reusable row
the call returns ENOSPC. A row with an exhausted generation returns
EOVERFLOW. This profile permits up to two names for one regular file
and does not expand the two-inode storage pool.

Both names refer to the same inode number. Linking changes only the
namespace row. Contents, generations, open descriptions and mode remain
intact. stat, fstat and statx report two links, including staged fstat.
The derived namespace mask carries detached inode bits in its low two
bits and the twice-linked inode above them. No additional context
storage is allocated.

Removing one alias leaves the survivor linked and restores the spare
inode number to the detached row, regardless of which name was removed.
That slot can then host a new file. Removing the final name keeps
existing descriptions usable with zero links. Renaming one alias
onto the other is a successful no-op. Whole-kernel acceptance remains
on hold and the default boot is unchanged.

## Verification

~~~sh
python3 -I -S -B tests/test_disk_init_hardlinks.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/hardlinks
~~~

The [campaign](../tests/test_disk_init_hardlinks.py) checks both inode
orders, both unlink orders, all supported component lengths, exact
metadata and failed-call atomicity. The Linux child verifies shared
inode numbers, link counts, data and mode changes. PC and Q35 check
independent opens, reads after writes and truncation, alias renames,
publication by descriptor, exhausted capacity and spare slot reuse.
The cumulative file matrix selects these cases at the hardlinks stage.
