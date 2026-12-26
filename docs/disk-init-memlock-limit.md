# A task memory lock limit

The [memlock_limit provider](../src/disk_init_memlock_limit.inc.hepta)
extends [kcmp](disk-init-kcmp.md) with setrlimit (160) and the
RLIMIT_MEMLOCK forms of getrlimit (97) and prlimit64 (302).
Both memory lock limits start at 4096 bytes, the size of the
lockable data page. Task bytes 122768 through 122783 hold the
reductions from the initial soft and hard limits. Lowering the hard
limit is irreversible for this unprivileged task.

An invalid input pointer fails before lookup. A proposed soft limit
above the hard limit fails with EINVAL. Raising the hard limit fails
with EPERM. A successful update takes effect before prlimit64 writes
the previous limits, even if that write faults. Input and output
may overlap. Lowering the budget leaves existing locks intact.
A zero soft limit blocks mlock and mlock2 with EPERM. A positive
limit below one page cannot cover a locked page and returns ENOMEM.
Unlocking is still permitted.

The fixed eight-descriptor NOFILE query keeps its prior behavior.
Changes to NOFILE, other resources, privileged increases, arbitrary
processes and general memory accounting remain unsupported. Default
profiles and full Linux acceptance are unchanged. See Linux
[resource limits](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c)
and [memory locking](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/mm/mlock.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_memlock_limit.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/memlock_limit
~~~

The [campaign](../tests/test_disk_init_memlock_limit.py) checks
all pointer offsets and state after every call. The unprivileged
Linux child needs an initial hard memory lock limit of at least
4096 bytes. It lowers its own limit for 126 comparisons. PC and
Q35 each check 20 results and the complete page, then replay both
observations.
