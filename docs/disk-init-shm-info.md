# System V shared memory capacity and usage

The [information provider](../src/disk_init_shm_info.inc.hepta)
extends [segment reservations](disk-init-shm-segment.md).
IPC_INFO returns the 72-byte x86-64 shminfo64 with one segment,
one total page and a supported size of 1 to 4096 bytes.
SHM_INFO returns the 48-byte shm_info with the current segment
count and reserved page count. The unattached segment has no
resident or swapped pages. Both commands return the highest
live index, or zero when empty.

See Linux [ipc/shm.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/ipc/shm.c)
and [include/uapi/linux/shm.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/shm.h).
The profile leaves full Linux acceptance unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_shm_info.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/shm_info
~~~

The [campaign](../tests/test_disk_init_shm_info.py) checks 9,538
frames and 126 Linux comparisons. Linux usage includes other
segments in the host namespace and is checked against the test
reservation and capacity constraints. PC and Q35 each check
17 calls, including simultaneous allocation of a queue, a
semaphore and a segment, full-page output and saved replay.
