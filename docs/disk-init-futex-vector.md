# Native futex vectors and requeue

The [vector provider](../src/disk_init_futex_vector.inc.hepta) extends
[futex words](disk-init-futex-words.md) with x86-64 futex_waitv (449)
and futex_requeue (456). It also accepts FUTEX_REQUEUE and
FUTEX_CMP_REQUEUE through futex (202).

The vector reader accepts one through 128 native 24-byte wait entries.
It validates flags, reserved fields and 32-bit values before looking up
the futex keys. A separate pass checks the keys for all entries before
reading the first word. A later invalid shared key can therefore fail
before an earlier mismatched value. A mismatch returns EAGAIN and an
all-matching vector with a zero timeout returns ETIMEDOUT.

The requeue call accepts a pair of entries with matching flags.
It checks both keys, signed wake and requeue counts and the source
comparison. Without queued peers, a valid request returns zero. The
legacy unconditional form needs no source value comparison.

Blocking waits, queue migration between tasks, priority inheritance,
NUMA flags and cross-process mappings remain outside the single-task
profile. The default image and full Linux acceptance remain unchanged.
Reference behavior comes from the pinned Linux
[syscalls](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/futex/syscalls.c),
[wait setup](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/futex/waitwake.c)
and [requeue paths](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/futex/requeue.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_futex_vector.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/futex-vector
~~~

The [campaign](../tests/test_disk_init_futex_vector.py) tests every
supported vector length at the user page boundary. Linux comparisons
use independent host addresses, expired timeouts and unchanged-buffer
checks. PC and Q35 verify 25 returns and the full page. A WAKE_OP
changes the source word between two vector comparisons.
