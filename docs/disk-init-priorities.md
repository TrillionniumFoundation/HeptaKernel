# CPU and I/O priorities for the single task

The [priority provider](../src/disk_init_priorities.inc.hepta) extends
[open status](disk-init-open-status.md) with four x86-64 calls. It keeps
the task's nice value at offset 122320 and its raw I/O priority at
122328. Each value occupies an eight-byte word and starts at zero.
The one live process and its group have ID 1 and the user has ID 0.

| Number | Call | Scope |
| --- | --- | --- |
| 140 | getpriority | Return 20 minus the task's nice value |
| 141 | setpriority | Accept a numerical increase through 19 and clamp larger requests |
| 251 | ioprio_set | Store class, hint and level, or clear the explicit class |
| 252 | ioprio_get | Report raw per-process priority or effective group/user priority |

The model has no privilege to raise CPU priority or set real-time I/O
priority. Those attempts fail with EACCES and EPERM respectively.
A group or user query with no explicit I/O class derives a best-effort
level from the current nice value. An explicit best-effort or idle
class persists across subsequent nice changes.

These are per-task state transitions in a single runnable task. They
do not implement arbitration between tasks or a block-device queue.
The default image and full Linux acceptance remain unchanged. The
reference paths are [Linux priority syscalls](https://github.com/torvalds/linux/blob/v6.18/kernel/sys.c),
[I/O priority](https://github.com/torvalds/linux/blob/v6.18/block/ioprio.c)
and the [effective priority helpers](https://github.com/torvalds/linux/blob/v6.18/include/linux/ioprio.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_priorities.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/priorities
~~~

The [campaign](../tests/test_disk_init_priorities.py) checks the
selector and all three guarded frame buffers. The Linux comparison
creates a private session and changes only its child and that child's
own group. It expects a nonnegative starting nice value and ordinary
unprivileged priority limits. User-wide changes are checked only in
the isolated HIA task. PC and Q35 compare all 33 results, exit status
and the complete 4 KiB page against a saved replay.
