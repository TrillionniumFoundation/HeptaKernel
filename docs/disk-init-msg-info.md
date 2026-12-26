# System V queue limits and utilization

The [information provider](../src/disk_init_msg_info.inc.hepta)
extends [message receive](disk-init-msg-receive.md).
IPC_INFO exposes the namespace capacity of one message queue
and 16-byte message and default queue limits. MSG_INFO reports
the current queue count, message count and payload bytes.
Both return the highest index in use, or zero when empty.

The 32-byte x86-64 msginfo result includes the fixed historical
fields and zeroed padding. Lowering msg_qbytes on an individual
queue leaves the namespace defaults unchanged. Only one message
can be pending at a time.

See Linux [ipc/msg.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/msg.c)
and [include/uapi/linux/msg.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/msg.h).
This opt-in profile leaves full Linux acceptance unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_msg_info.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/msg_info
~~~

The [campaign](../tests/test_disk_init_msg_info.py) checks
9,623 frames and 128 Linux comparisons. The child checks
namespace-dependent fields against its own queue and payload.
PC and Q35 each check 18 calls, full-page output and saved
replay.
