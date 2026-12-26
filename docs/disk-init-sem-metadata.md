# Private semaphore permissions and status

The [metadata provider](../src/disk_init_sem_metadata.inc.hepta)
extends [the undo profile](disk-init-sem-undo.md) with four
semctl commands. IPC_STAT requires the current ID. SEM_STAT
and SEM_STAT_ANY select the low 15-bit index and return the
complete ID including its generation. SEM_STAT_ANY can read
metadata without a read bit.

IPC_SET copies the x86-64 semid64_ds and replaces the nine
permission bits. Subsequent operations see the change. The
value, last actor and private undo adjustment survive it.
The only supported owner is UID and GID zero. Invalid ID
sentinels return EINVAL and changing ownership is unsupported.
The 104-byte status record reports a single semaphore, the
mode and sequence, and zero timestamps. The profile has no
wall clock for creation, modification or operation time.

See Linux [ipc/sem.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/sem.c),
[ipc/util.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/util.c)
and [the x86 layout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/uapi/asm/sembuf.h).
The profile is opt-in and leaves full Linux acceptance unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_sem_metadata.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/sem_metadata
~~~

The [campaign](../tests/test_disk_init_sem_metadata.py) checks
11,538 frames across modes, pointer boundaries, live IDs,
stale IDs and invalid state. The 71 Linux comparisons use a
private set and normalize the host owner, sequence and change
time after validating those fields. PC and Q35 each check
23 calls, full-page output and saved replay.
