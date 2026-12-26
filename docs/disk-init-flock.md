# Advisory whole-file locks in disk-init

The [flock provider](../src/disk_init_flock.inc.hepta) adds x86-64 syscall
73 to the [statfs profile](disk-init-statfs.md). The native descriptor
graph identifies both the open file description and its inode. A shared
lock, exclusive lock or unlock applies to that description. A duplicate
descriptor sees the same lock and may change or release it. Independent
opens of the same inode contend, even after unlink. Locks are advisory
and do not restrict ordinary reads or writes.

Eight 64-bit words in the half-open context interval [119504, 119568)
follow the eight description slots. Zero means unlocked. The words 1
and 2 encode shared and exclusive locks. The request validates all
records before changing one, including conflicts within existing state.
After successful close, close_range, dup2 or dup3, the provider clears
locks on descriptions released by the lifecycle owner. A close-on-exec
flag change retains the description and its lock.

Linux [flock handling](https://github.com/torvalds/linux/blob/v6.18/fs/locks.c)
removes a prior lock before testing a conversion. A conflicting nonblocking
upgrade therefore drops the shared lock and returns EAGAIN. An uncontended
blocking request succeeds immediately. The single-task guest cannot wait
on another description, so a contended blocking request returns EOPNOTSUPP
and leaves the old lock intact. The accepted operations are LOCK_SH,
LOCK_EX and LOCK_UN with optional LOCK_NB. Other commands, including
obsolete mandatory locking, return EINVAL. Network filesystems, record
locks, waiting and cross-task synchronization are outside this profile.

## Verification

```sh
python3 -I -S -B tests/test_disk_init_flock.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/flock
```

The [campaign](../tests/test_disk_init_flock.py) checks whole frames,
context, neighboring words, aliases, independent inodes and invalid
states. Its Linux child opens files independently, duplicates both
descriptors, and compares nonblocking operation sequences and error
precedence. PC and Q35 also check conversion failure, alias replacement,
retirement after the final close, close_range with and without CLOEXEC,
unlink and file slot reuse. The cumulative file regression helper accepts
the optional flock profile. Default boot and whole-kernel qualification
remain unchanged.
