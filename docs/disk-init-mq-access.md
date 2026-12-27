# POSIX queue access modes

The [access profile](../src/disk_init_mq_access.inc.hepta)
supports O_RDONLY and O_WRONLY alongside O_RDWR. Independent opens
of the same queue can have different access modes. A read-only
descriptor cannot send, and a write-only descriptor cannot receive.
Either attempt returns EBADF and leaves the queue intact.

Both descriptor and open-file-description tables record the mode,
including on the initial allocation. F_GETFL reports it, and dup
preserves it. The shared socket helper still creates accepted
endpoints with read-write access. The namespace still requires
explicit queue dimensions and mode 0600 on creation. Permissions
between different users and blocking waits remain outside scope.
Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_mq_access.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mq_access
python3 -I -S -B tests/check_disk_init_event_stack.py build/mq_access/guest.elf
~~~

The [campaign](../tests/test_disk_init_mq_access.py) checks both
inode slots and all nine ordered access mode combinations against
independent Linux queues. A seeded sequence mixes successful and
refused sends, receives, copy faults and notification registration.
PC and Q35 replay a duplicate reader that outlives both its original
descriptor and the queue name.
