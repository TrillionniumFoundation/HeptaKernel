# Process-owned record locks

The [POSIX profile](../src/disk_init_posix_locks.inc.hepta) adds fcntl
F_SETLK and immediate F_SETLKW operations alongside the existing
[open-description locks](disk-init-ofd-locks.md). It shares the
validated offset arithmetic, access checks, lock splitting and
coalescing machinery. The single task owns one lock set per inode.

F_GETLK ignores locks from this task and reports conflicting OFD
locks with PID −1. Conversely, F_OFD_GETLK can see conflicting
process-owned locks with PID 1. Incompatible nonblocking requests
return EAGAIN. If a blocking request would have to sleep, it returns
EOPNOTSUPP. Waiting, deadlock detection, interruption and multi-task
ownership remain outside this profile.

The task context reserves [121840, 121984) for three ranges on each
of two inodes. As in [Linux fs/locks.c](https://github.com/torvalds/linux/blob/v6.18/fs/locks.c),
closing any descriptor for an inode releases all the process locks
on it. The frame records the targeted inode mask before close,
close_range, dup2 or dup3 and retires those locks on successful
completion. A failed replacement, dup2 with identical descriptors
or a close-on-exec-only request preserves them. OFD locks still live
until the final reference to their open description disappears.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_posix_locks.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/posix-locks
~~~

The [campaign](../tests/test_disk_init_posix_locks.py) exercises
independent opens, aliases, successful and failed descriptor replacement,
lock conversion and mixed ownership. It maps the actual Linux test
process PID to the guest PID after checking the observed owner.
Both guest boards exercise close, close_range, dup2, unlink and query
records through saved whole-page replay. The default image and full
Linux acceptance status remain unchanged.
