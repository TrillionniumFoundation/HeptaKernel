# Receiving a typed System V message

The [receive provider](../src/disk_init_msg_receive.inc.hepta)
extends [typed sends](disk-init-msg-send.md) with x86-64
msgrcv (70). It selects the single pending message by positive
type, negative upper bound, zero or MSG_EXCEPT. IPC_NOWAIT
reports ENOMSG on an empty queue or a nonmatching type.
An undersized destination returns E2BIG and preserves the
message unless MSG_NOERROR permits truncation.

A matched receive consumes the message and records the caller
PID even when the final user copy fails. A complete type word
must fit. The provider copies the available payload prefix
and returns EFAULT when the page ends early. Both payload
words and the stored type are cleared. Blocking receives and
MSG_COPY remain unsupported in this profile.

See Linux [ipc/msg.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/msg.c).
This profile leaves full Linux acceptance unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_msg_receive.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/msg_receive
~~~

The [campaign](../tests/test_disk_init_msg_receive.py) checks
10,738 frames and 176 Linux comparisons. It verifies complete
payloads for every length, filtering, truncation, rollback
on E2BIG and consumption on a null destination. PC and Q35
each check 21 calls, full-page output and saved replay.
