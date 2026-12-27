# POSIX queue names and open file descriptions

The [queue profile](../src/disk_init_mq_open.inc.hepta) adds
mq_open (240) and mq_unlink (241) using Linux's raw syscall
name convention. The name excludes the leading slash used by
libc. Names contain up to 255 bytes. A slash yields EACCES.

A named queue retains its inode even after the last close.
The regular file allocator, anonymous allocator and filesystem
free-block accounting skip these inodes. Unlink drops the name
while any open descriptors retain their queue and independent
status flags. The last close then releases that inode. The
same name can be used again while the old queue remains open
when a spare inode is available.

The current creation model takes mode 0600, O_RDWR and explicit
limits of one to ten messages and one to 320 bytes per message.
The kernel sets FD_CLOEXEC on every queue descriptor. An explicit
O_CLOEXEC is also visible through F_GETFL on Linux. Bytes 296
through 303 record this flag per open file description within
each queue. Poll reports writable space on an empty queue.

The graph continues to contain two data slots and eight file
descriptors. O_RDONLY, O_WRONLY, default queue sizing, other
creation modes, timed transfers, notification and formatted
status reads remain outside this stage. Queue records never
pass through the regular read or write path.

The [builder](../tools/build_disk_init_mq_open.py) verifies the
parent sources, folds six identical graph helpers to recover space,
and retains a single relocation to the event dispatcher. Provider
imports and exports are unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_mq_open.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mq_open
python3 -I -S -B tests/check_disk_init_event_stack.py build/mq_open/guest.elf
~~~

The [campaign](../tests/test_disk_init_mq_open.py) checks names,
resource bounds, reopening, flags, readiness and unlink against
Linux queues created with private random names. Both guest boards
close and reopen a queue with no live descriptions, reject a
competing allocation and reuse the released slot. Full Linux
acceptance remains on hold.
