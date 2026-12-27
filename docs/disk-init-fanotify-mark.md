# File identifier marks and events

The optional fanotify_mark profile implements x86-64 syscall 301 for an
unprivileged FAN_REPORT_FID group and one regular RAM file. The
[HIA change](../src/disk_init_fanotify_mark.inc.hepta) accepts a flat name
relative to AT_FDCWD, a single leading slash or a file descriptor with a
null path. ADD combines masks, REMOVE subtracts them and FLUSH removes
the mark. A queued event remains readable after removal.

Successful opens, reads, writes and final closes generate OPEN, ACCESS,
MODIFY, CLOSE_WRITE and CLOSE_NOWRITE events. The file graph supplies the
target identity and tracks the storage generation across writes. Reusing
a storage slot invalidates a stale mark. The group uses one coalesced
record for the single target and task. Its 52 bytes include ABI version 3,
the event mask, FAN_NOFD, PID 1 and an FID record with the RAM fsid and
the same identity handle as name_to_handle_at. Poll and FIONREAD reflect
the queued bytes. A short read reports EINVAL and leaves the event queued.
A fault after dequeue reports EFAULT.

This slice excludes directory trees, multiple identities, permission
mediation, mount and filesystem marks, and other report layouts. It
inherits the two-slot storage limit, the flat-name resolver and the
single-task restrictions on blocking waits and vector reads.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_fanotify_mark.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/fanotify-mark
python3 -I -S -B tests/check_disk_init_directory_stack.py build/fanotify-mark/guest.elf
~~~

The [test](../tests/test_disk_init_fanotify_mark.py) uses only the child's
own temporary files for the Linux comparison. It needs unprivileged
fanotify and a filesystem exposing eight-byte FID handles, such as ext4.
It obtains the native file handle, fsid and PID independently and checks
the entire delivered record. Other checks cover both RAM slots, mask
merging, stale targets, path and output boundaries, fault consumption
and guest duplication with final close. Both PC and Q35 replay the
saved observations.
