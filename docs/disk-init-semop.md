# Atomic System V semaphore operations

The [vector provider](../src/disk_init_semop.inc.hepta) extends
[private semaphores](disk-init-semaphore.md) with x86-64 semop
(65) and semtimedop (220). A call accepts up to 500 six-byte
operations on the single semaphore. The first pass validates
every index and determines the required access. The second
pass evaluates operations in order and publishes one final
value and the current PID. A failed operation leaves the entire
vector unapplied.

A zero operation waits for zero. Negative operations require
the specified value and positive operations check SEMVMX.
IPC_NOWAIT or an expired zero timeout returns EAGAIN when
an operation would block. A valid future timeout works for
immediate operations. Blocking waits and SEM_UNDO remain
outside this profile.

See Linux [ipc/sem.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/sem.c)
and [include/uapi/linux/sem.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/sem.h).
The default build and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_semop.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/semop
~~~

The [campaign](../tests/test_disk_init_semop.py) checks 6,914
frames and 521 Linux comparisons. The Linux child uses its
own temporary IPC_PRIVATE set and checks values after both
successful and failed transactions. PC and Q35 each verify
24 calls, full-page output and saved replay.
