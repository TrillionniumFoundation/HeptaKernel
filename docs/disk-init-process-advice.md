# Vectored self memory advice

The [process_madvise provider](../src/disk_init_process_advice.inc.hepta)
adds x86-64 syscall 440 for PIDFD_SELF_THREAD and
PIDFD_SELF_THREAD_GROUP. It extends metadata object 103,
keeping the [five-provider interface](disk-init-zero-sleep.md)
and the other four objects unchanged.

The 4 KiB data page is private and resident. MADV_WILLNEED,
MADV_POPULATE_READ and MADV_POPULATE_WRITE accept that
page. MADV_DONTNEED clears it unless it is locked.
MADV_DONTNEED_LOCKED permits clearing a locked page.
The provider checks the complete input vector before
processing its entries. It counts the original lengths of
successful ranges, including repeated references to the same
page. An error after one or more nonempty successful ranges
returns the completed prefix length.

The array may alias the discarded page. All reads finish
before the single clearing operation. This preserves the
later vector entries while processing the request.
This profile supports at most 256 entries fitting inside
the data page. It has no external pidfds, remote address
spaces, page eviction or protection changes. Full Linux
acceptance remains unchanged.

See [Linux mm/madvise.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/madvise.c),
[pidfd_get_task](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/pid.c)
and the [self-pidfd constants](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/fcntl.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_process_advice.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/process_advice
~~~

The [campaign](../tests/test_disk_init_process_advice.py)
checks 13,658 frames and 226 Linux comparisons with a private
anonymous mapping. It verifies the full page and the task
state across input faults, overlapping vectors, prefix errors
and page locks. PC and Q35 each check 16 calls and replay.
