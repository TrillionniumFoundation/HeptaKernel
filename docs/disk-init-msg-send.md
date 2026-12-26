# Sending a typed System V message

The [send provider](../src/disk_init_msg_send.inc.hepta) extends
[private queues](disk-init-msg-queue.md) with x86-64 msgsnd
(69). An accepted message has a positive signed 64-bit type
and zero to 16 payload bytes. The provider checks both the byte
and message count against msg_qbytes, then publishes the type,
payload, sender PID and length. A zero-length message occupies
a slot. IPC_STAT and MSG_STAT_ANY expose queue usage even if
IPC_SET subsequently lowers the byte limit below occupancy.

A request beyond the byte or count limit gets EAGAIN with
IPC_NOWAIT. A request that would wait, or a second pending
message within the configured limit, gets EOPNOTSUPP in
this one-message profile. Removal discards the payload.

See Linux [ipc/msg.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/msg.c).
This profile leaves full Linux acceptance unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_msg_send.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/msg_send
~~~

The [campaign](../tests/test_disk_init_msg_send.py) checks
8,217 frames and 170 Linux comparisons, including every
supported length on a queue with a matching byte limit.
The child uses IPC_NOWAIT and removes each queue. PC and Q35
each check 19 calls, full-page output and saved replay.
