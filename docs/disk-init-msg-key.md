# Named System V queues

The [key provider](../src/disk_init_msg_key.inc.hepta) extends
[the queue copy profile](disk-init-msg-copy.md). Nonzero keys
can create or find the single queue. IPC_CREAT and IPC_EXCL
together reject duplicate creation. Lookup combines permission
requests from the three mode classes and checks the caller's
owner bits. A successful lookup preserves pending messages and
history. IPC_STAT, MSG_STAT and MSG_STAT_ANY return the key.

IPC_PRIVATE still requests a new queue. Removing a queue drops
its key. Recreating it issues a fresh ID. The key occupies the
last four bytes of the existing queue header.

See Linux [ipc/util.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/util.c)
and [ipc/msg.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/msg.c).
The profile leaves full Linux acceptance unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_msg_key.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/msg_key
~~~

The [campaign](../tests/test_disk_init_msg_key.py) checks 8,413
frames and 131 Linux comparisons. The child obtains an unused
key through exclusive creation, tests only its own queue and
removes it on exit. PC and Q35 each check 21 calls, full-page
output and saved replay.
