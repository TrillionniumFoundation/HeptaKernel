# Reserving one unattached System V shared memory segment

The [segment provider](../src/disk_init_shm_segment.inc.hepta)
extends [IPC key lookup](disk-init-msg-key.md) with x86-64
shmget (29) and shmctl (31). The namespace accepts one private
or named reservation of 1 to 4096 bytes. The reservation
counts against capacity immediately. No resident page is
needed before the first attachment.

IPC_STAT, SHM_STAT and SHM_STAT_ANY report the 112-byte
x86-64 shmid64_ds with the key, mode, sequence, exact
requested size, creator PID 1 and no attachments. IPC_SET
changes the permission bits for the same owner. IPC_RMID
releases the reservation and advances the ID. A named lookup
checks the existing size and requested permissions. Exclusive
creation rejects an existing key before checking size.

The ID, mode, size and key occupy [119488,119504) in the
task context, between file modes and whole-file locks.
Attach, detach, data transfer, huge pages, no-reserve
allocation, locking and ownership changes are outside this
profile. Timestamps are zero. Full Linux acceptance remains
unchanged.

See Linux [ipc/shm.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/shm.c),
[ipc/util.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/util.c)
and [the segment layout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/shmbuf.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_shm_segment.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/shm_segment
~~~

The [campaign](../tests/test_disk_init_shm_segment.py) checks
14,101 frames and 195 Linux comparisons. It handles private
and exclusively created named segments, normalizes the host
owner, sequence, creator and change time after checking them,
and removes every test segment. PC and Q35 each check 20 calls,
full-page output and saved replay.
