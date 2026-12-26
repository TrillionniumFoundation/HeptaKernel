# Private System V semaphore undo adjustments

The [undo provider](../src/disk_init_sem_undo.inc.hepta) extends
[atomic vectors](disk-init-semop.md). Every successful SEM_UNDO
operation records its inverse against the calling task. Both
the value and signed 16-bit adjustment commit together. An
adjustment outside -32768 through 32767 fails with ERANGE.

SETVAL, SETALL and IPC_RMID discard pending adjustments on
success. A successful unshare(CLONE_SYSVSEM) releases the
last reference to the private undo list and applies its
pending change with saturation at zero and SEMVMX. Bytes
122750 through 122751 hold the adjustment. This profile has
one task, one semaphore and no external observer after exit.
It cannot test child inheritance, shared lists or blocking
waits.

See Linux [ipc/sem.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/sem.c)
and [kernel/fork.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/fork.c).
The profile is opt-in and leaves full Linux acceptance unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_sem_undo.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/sem_undo
~~~

The [campaign](../tests/test_disk_init_sem_undo.py) checks
3,819 frames and 60 Linux comparisons. The Linux child uses
its own temporary set and releases its private undo list
through unshare. PC and Q35 each verify 23 calls, full-page
output and saved replay.
