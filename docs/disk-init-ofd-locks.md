# Open-file-description byte-range locks

The [OFD profile](../src/disk_init_ofd_locks.inc.hepta) adds fcntl
F_OFD_GETLK, F_OFD_SETLK and the immediate case of F_OFD_SETLKW to
the [three-provider image](disk-init-metadata-ops.md). F_GETLK also
reports conflicting OFD locks to the process. Process-owned lock
acquisition and sleeping wait queues remain outside this profile.

Lock ranges use signed 64-bit offsets, SEEK_SET, SEEK_CUR or SEEK_END.
A negative length selects bytes immediately before the resolved
offset and a zero length extends through the largest signed offset.
The caller supplies a 32-byte x86-64 struct flock in the guest page.
The code checks the descriptor, range arithmetic, open mode and
OFD owner field. Conflict reports use SEEK_SET and PID −1 and preserve
both padding words. F_OFD_GETLK with F_UNLCK queries locks owned by the
same open description, as in
[Linux fs/locks.c](https://github.com/torvalds/linux/blob/v6.18/fs/locks.c).

## Ownership and limits

Aliases share the same lock owner. Independent opens of the same inode
can hold overlapping read locks. Incompatible nonblocking requests
return EAGAIN. A conflicting wait request returns EOPNOTSUPP.
close, close_range, dup2 and dup3 remove the ranges after the final
reference to a description disappears. Whole-file flock state is
independent.

Each of the eight open descriptions has space for three distinct
ranges in [121120, 121696). Each entry stores three 64-bit words
for type, start and exclusive end. The provider validates order and
merges touching ranges of the same type before publishing an update.
A fourth disjoint segment returns ENOLCK and preserves all previous
locks. The temporary 72 bytes in [121696, 121768) are checked before
use and cleared on commit and on exhaustion.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_ofd_locks.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/ofd-locks
~~~

The [campaign](../tests/test_disk_init_ofd_locks.py) uses an independent
interval model, guarded frames and a Linux child with duplicated and
independent file descriptions. The PC and Q35 workloads cover
conversion, conflict, replacement, close-on-exec, release, query output
and a final descriptor reuse, with saved whole-page replay. The default
image and full Linux acceptance status are unchanged.
