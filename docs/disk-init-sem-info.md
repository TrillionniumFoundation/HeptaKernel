# Semaphore limits and utilization

The [information provider](../src/disk_init_sem_info.inc.hepta)
extends [semaphore status](disk-init-sem-metadata.md).
IPC_INFO reports capacity for one set of one semaphore,
500 operations per vector and SEMVMX 32767. The unused
legacy fields retain their Linux constants. SEM_INFO
reports actual allocated sets and semaphore counts.
Both commands return the highest live index, or zero for
an empty namespace. They accept any nonnegative semid.

See Linux [ipc/sem.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/sem.c)
and [include/uapi/linux/sem.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/sem.h).
This opt-in profile leaves full Linux acceptance unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_sem_info.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/sem_info
~~~

The [campaign](../tests/test_disk_init_sem_info.py) checks
10,600 frames and 132 Linux comparisons. The child checks
the host namespace limits and counts independently, validates
the active index against its own set and compares the legacy
fields and exact output extent. PC and Q35 each check 13
calls, including release and allocation under a new index.
