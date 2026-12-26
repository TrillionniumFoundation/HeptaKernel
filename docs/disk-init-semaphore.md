# Private System V semaphore

The [semaphore provider](../src/disk_init_semaphore.inc.hepta)
extends [MDWE](disk-init-mdwe.md) with x86-64 semget (64)
and semctl (66). The single task's IPC namespace has one set
of one semaphore. IPC_PRIVATE allocates the slot. IPC_RMID
clears it and advances the identifier so stale handles cannot
reach a replacement. Exhausted identifiers and occupied slots
fail without modifying the set.

Task bytes 119680 through 119695 hold four 32-bit fields.
They are the identifier, presence and permissions, current
value and last modifying PID. GETVAL and SETVAL read and
write a scalar. GETALL and SETALL transfer a two-byte array.
The owner permission bits control access. GETPID reports the
initial zero or the last updating task. GETNCNT and GETZCNT
report zero because this profile has no waiting tasks.

Named sets, multiple elements, IPC metadata operations,
other tasks and blocking transactions remain outside this
profile. See Linux [ipc/sem.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/sem.c)
and [include/uapi/linux/sem.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/sem.h).
The default build and full Linux acceptance remain unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_semaphore.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/semaphore
~~~

The [campaign](../tests/test_disk_init_semaphore.py) checks
14,127 frames and 109 Linux comparisons. The Linux child
creates and removes its own IPC_PRIVATE set and maps its
identifier and PID to guest values. PC and Q35 each verify
24 calls, full-page output and saved replay.
