# Legacy rseq registration for the single task

The [rseq implementation](../src/disk_init_rseq.inc.hepta) extends
[process operations](disk-init-process-ops.md) with syscall 334.
It tracks a 32-byte legacy registration and its signature in task
bytes 122688 through 122703. Registration requires 32-byte alignment.
It clears the critical-section pointer and flags, publishes the
single task's CPU, NUMA node and concurrency ID zero, and preserves
the final four bytes of padding. The slice-extension flag can be
passed for a legacy record and has no effect on it.

Re-registering a matching record returns EBUSY. Mismatched addresses
and sizes return EINVAL. A signature mismatch returns EPERM.
Unregistering clears the task registration and resets the four IDs
in the user record. It preserves the flags and critical-section
pointer. This profile has no migrating tasks, asynchronous
critical-section aborts or extended rseq records. An aligned request
for a larger initial registration returns EOPNOTSUPP. Default images
and full Linux acceptance remain unchanged.

Reference paths include the pinned
[rseq implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/rseq.c)
and [UAPI record](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/rseq.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_rseq.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/rseq
~~~

The [campaign](../tests/test_disk_init_rseq.py) tests every starting
byte of the user page, duplicates, corrupted registration words and
removal. A comparison process disables glibc's automatic registration
for that process only and pins itself to one CPU. It checks host IDs
before normalizing them to the single-CPU guest. PC and Q35 compare
18 results and the whole user page, then replay both observations.
