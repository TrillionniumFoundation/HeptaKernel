# Locking an unattached shared memory segment

The [lock provider](../src/disk_init_shm_lock.inc.hepta)
extends [the IPC key profile](disk-init-sem-key.md) with
shmctl SHM_LOCK and SHM_UNLOCK. The first lock charges
one page against the owner's shared memory lock limit.
This charge is separate from the task's mlock page.
SHM_LOCKED is stored in the existing mode word and reported
in all three status commands. Changing permission bits
preserves the charge. Unlock and removal release it.

An unprivileged caller with a zero soft RLIMIT_MEMLOCK gets
EPERM. A positive subpage budget returns ENOMEM for a fresh
charge. A repeated lock on the same segment needs no further
charge. This single-owner profile has no other segments,
resident pages, swap or attachment operations.

See Linux [ipc/shm.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/shm.c),
[mm/shmem.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/shmem.c)
and [mm/mlock.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mlock.c).
Full Linux acceptance remains unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_shm_lock.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/shm_lock
~~~

The [campaign](../tests/test_disk_init_shm_lock.py) checks
21,240 frames and 40 Linux comparisons. The unprivileged
child needs a hard limit of at least one page and no other
shared-memory lock charges for its owner. It varies its own
soft limit, checks SHM_LOCKED after each operation and restores
the original limit. PC and Q35 each check 20 calls, full-page
output and saved replay.
