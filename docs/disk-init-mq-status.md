# POSIX queue status through file descriptors

The [status provider](../src/disk_init_mq_status.inc.hepta) handles
read, pread64 and lseek on either a linked or an unlinked message queue.
The 60-byte line reports the total payload bytes in occupied slots,
the SIGEV_NONE registration and its owner. In the single-task image
the registering process has PID 1. Reading does not dequeue messages.
A short copy advances the shared position by the number of bytes
actually returned. An explicit pread64 offset leaves that position alone.

The seek API uses the Linux mqueue inode size of 80 for SEEK_END,
SEEK_DATA and SEEK_HOLE. The status line ends earlier. The access
check rejects reading from an O_WRONLY description and writing to
an O_RDONLY description with EBADF. Queue writes through write and
pwrite64 return EINVAL on a writable description.

All three HIA routines reside in provider 103. They retain the six
provider interfaces and the existing event guard, with no additional
imports. Queue operations use one mapped 4 KiB user page. Vectored
status reads, more than one task and signal delivery remain outside
this profile. Full Linux acceptance remains on hold.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_mq_status.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/mq_status
python3 -I -S -B tests/check_disk_init_event_stack.py build/mq_status/guest.elf
~~~

The [campaign](../tests/test_disk_init_mq_status.py) tests both queue
slots, all access modes, large positions and copies crossing into a
protected page on Linux. Each system formats the owner using its own PID.
Both PC and Q35 replay reads and seeks across duplicate descriptors and
check status before and after notification, sending and unlinking.
