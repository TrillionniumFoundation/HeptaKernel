# Private System V message queues

The [queue provider](../src/disk_init_msg_queue.inc.hepta) extends
[the IPC image](disk-init-sem-info.md) with x86-64 msgget (68)
and msgctl (71). One IPC_PRIVATE queue can be live at a time.
Creation returns a fresh nonnegative ID. IPC_RMID releases the
queue, clears its storage and advances the ID without wrapping.

IPC_STAT, MSG_STAT and MSG_STAT_ANY expose a 120-byte msqid64_ds.
The indexed commands use the low 15 bits and return the full
ID. MSG_STAT_ANY bypasses the read check. IPC_SET updates owner
permission bits and the queue byte limit from zero to 16. The
guest owner is UID and GID zero. Changes to ownership, named
queue creation, message transfer and wall-clock timestamps
remain outside this profile.

The 16 bytes at [122304,122320) hold the ID, mode with a live
bit, byte limit, stored length plus one, send and receive
history and a reserved key. The queue owns the 8-byte type at
119608 and two 8-byte payload words at 122368 and 122392.
Its state is independent of the adjacent semaphore and task
fields.

See Linux [ipc/msg.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/msg.c)
and [the message layout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/msgbuf.h).
This profile is opt-in and leaves full Linux acceptance unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_msg_queue.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/msg_queue
~~~

The [campaign](../tests/test_disk_init_msg_queue.py) checks
13,532 frames and 169 Linux comparisons. The Linux child sets
its own IPC_PRIVATE queue to the same byte limit, validates
the host sequence, owner and change time before normalization
and removes the queue on exit. PC and Q35 each check 19 calls,
full-page output and saved replay.
