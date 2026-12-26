# Single-CPU memory barriers

The [membarrier provider](../src/disk_init_membarrier.inc.hepta)
extends [personality](disk-init-personality.md) with x86-64 syscall
324. This profile has one online CPU and one user of its address
space. Linux skips the remote synchronization work in this case.
GLOBAL and GLOBAL_EXPEDITED need no registration to issue the call.
PRIVATE_EXPEDITED and PRIVATE_EXPEDITED_RSEQ check their own
registration before taking the single CPU path.

QUERY advertises mask 927. GET_REGISTRATIONS returns the visible
mask computed from the three ready bits at task bytes
[122792,122800). Registering the RSEQ operation also exposes the
private registration bit, yet PRIVATE_EXPEDITED still returns
EPERM until its separate registration. Only the RSEQ operation
accepts the CPU selector flag. The profile has no remote CPU or
other thread to interrupt. SYNC_CORE commands and unknown
commands return EINVAL. SMP synchronization, restart delivery,
the default build and full Linux acceptance remain outside this
change.

See Linux [kernel/sched/membarrier.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sched/membarrier.c)
and [include/uapi/linux/membarrier.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/membarrier.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_membarrier.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/membarrier
~~~

The [campaign](../tests/test_disk_init_membarrier.py) exhausts
the low ten command bits across all eight readiness masks and
three flag values. The Linux child requires all advertised
commands and restricts the host QUERY result to that set. It
compares the remaining results directly across four registration
stages. PC and Q35 each verify 23 returns, the full user page and
saved replay.
