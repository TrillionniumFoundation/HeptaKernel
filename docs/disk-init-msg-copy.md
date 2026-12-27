# Non-destructive System V message copies

The [copy provider](../src/disk_init_msg_copy.inc.hepta) extends
[queue utilization](disk-init-msg-info.md) with Linux MSG_COPY
for msgrcv (70). A caller must pass IPC_NOWAIT and omit
MSG_EXCEPT. Position zero addresses the single pending message.
Other positions and an empty queue report ENOMSG.

A successful copy preserves the data, count and last receiver.
The provider checks the initial readable span up to the 16-byte
message limit and validates the final copy separately. A short
buffer reports E2BIG, or EINVAL with MSG_NOERROR because the
temporary copy cannot hold the entire message. A failed copy
also preserves queue state.

See Linux [ipc/msg.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/msg.c)
and [ipc/msgutil.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/msgutil.c).
The Linux comparison requires CONFIG_CHECKPOINT_RESTORE.
Full Linux acceptance remains unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_msg_copy.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/msg_copy
~~~

The [campaign](../tests/test_disk_init_msg_copy.py) checks
8,987 frames and 188 Linux comparisons. It repeats successful
and failed copies before consuming each payload. PC and Q35
each check 14 calls, full-page output and saved replay.
