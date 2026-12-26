# Locking the resident private data page

The [page_locks provider](../src/disk_init_page_locks.inc.hepta)
extends [madvise](disk-init-madvise.md) with mlock (149),
munlock (150) and mlock2 (325). It stores one lock mode in task
bytes 122728 through 122735. Zero means unlocked, one an ordinary
lock and two an on-fault lock. The fixed page is already resident,
so either lock mode covers it immediately. A later request for the
same page replaces the mode and one munlock clears it.

The provider aligns the start down and includes its byte offset
when rounding the length up. An unaligned zero-length request can
therefore affect a page. While locked, MS_INVALIDATE fails with
EBUSY and MADV_DONTNEED with EINVAL. MADV_DONTNEED_LOCKED clears
the page while preserving the lock. Invalid msync flags retain
their earlier EINVAL result.

The supported task can lock its single data page. Multi-page
changes, other mappings, process-wide locking, lock quota changes,
swapping, page migration and delayed faults remain open. Default
profiles and full Linux acceptance are unchanged. See the Linux
[lock implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mlock.c),
[msync](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/msync.c)
and [madvise](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/madvise.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_page_locks.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/page_locks
~~~

The [campaign](../tests/test_disk_init_page_locks.py) sweeps every
start offset and checks the full task, user page and frame.
The Linux child needs permission to lock one 4096-byte page. It
compares 476 calls, including repeated lock changes and lock
probes through invalidation and discard. PC and Q35 each check
20 returns and the full page, then replay both observations.
