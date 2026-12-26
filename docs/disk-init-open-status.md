# Linux open status on RAM files

The [open status profile](../src/disk_init_open_status.inc.hepta)
extends [execution seals](disk-init-memfd-exec.md). It accepts O_NOATIME,
O_NOFOLLOW, O_NOCTTY, O_DSYNC and O_SYNC for open, openat and openat2 on
existing regular files, named creation and O_TMPFILE. The profile keeps
status in each open file description. Dup operations share this state.
A distinct open on the same inode has independent status. The final
close clears status before reuse.

F_GETFL exposes O_NOFOLLOW and the requested sync flags. A raw
__O_SYNC bit also sets O_DSYNC. F_SETFL can set or clear O_NOATIME on
the task's own files. It preserves sync flags and O_NOFOLLOW. FIONBIO
changes only O_NONBLOCK. O_NOCTTY has no retained state on regular
files. Unsupported O_DIRECT requests still fail.

This RAM model has no controlling terminals or symbolic links. It
publishes writes directly to RAM, has no durable storage guarantee and
only changes file timestamps through explicit requests. There are no
additional users or ownership transfers in this profile. The default
image and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_open_status.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/open-status
~~~

The [campaign](../tests/test_disk_init_open_status.py) compares
descriptor status with Linux across all three open entry points and
both fcntl and ioctl updates. Guarded host frames check rejection,
including invalid combinations in the stored sync bits. PC and Q35
verify 35 returns and the complete 4 KiB page after alias, reopen,
creation, temporary-file and final-close sequences.
