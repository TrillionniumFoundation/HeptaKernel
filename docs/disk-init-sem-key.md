# Named System V semaphore sets

The [key provider](../src/disk_init_sem_key.inc.hepta) extends
[the shared-memory information profile](disk-init-shm-info.md)
to support named semget. A nonzero key selects the set. Zero
semaphores may be requested during lookup. Creation requires
exactly one. IPC_CREAT with IPC_EXCL rejects duplicate keys.
A successful lookup preserves the value, PID and undo
adjustment. The private set and named set share one slot.

Task bytes [119464,119468) hold the key. The three status
commands report it. IPC_RMID discards it with the set.
Message queues and shared memory have separate key spaces.

See Linux [ipc/sem.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/sem.c)
and [ipc/util.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/util.c).
Full Linux acceptance remains unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_sem_key.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/sem_key
~~~

The [campaign](../tests/test_disk_init_sem_key.py) checks 8,941
frames and 93 Linux comparisons. The child creates a set
exclusively, verifies its key, permission checks and retained
value, and removes it. PC and Q35 each check 21 calls, full-page
output and saved replay.
