# Versioned scheduler attributes

The [attribute provider](../src/disk_init_scheduler_attr.inc.hepta)
adds x86-64 sched_setattr (314) and sched_getattr (315) to the
[scheduler policy profile](disk-init-scheduler-policy.md). The legacy
and extended APIs share policy, reset-on-fork and nice values. The task
stores a custom fair scheduling slice in nanoseconds at offset 122352.
Offset 122360 contains the minimum utilization and the distance from
the maximum utilization to 1024 as two 32-bit values.

A zero slice selects the single-CPU base of 700000 ns. Nonzero fair
slices are clamped to the Linux range of 100000 through 100000000 ns.
KEEP_POLICY preserves the policy and reset flag. KEEP_PARAMS preserves
nice and slice. IDLE keeps the existing fair parameters. Utilization
limits can be set separately or together and reset with UINT32_MAX.
Invalid limits and denied priority changes leave all task fields intact.

The provider accepts the 48-byte and 56-byte versions and intermediate
lengths. On input, zero size selects the older layout. An invalid input
size or nonzero extension returns E2BIG and writes the supported size to
the first four bytes. On output, the reported size is capped at 56 and
the remainder of a larger buffer is zeroed. Each user buffer must fit
inside the 4 KiB page.

The single task has no competing run queue or frequency governor. This
profile exposes requested settings and syscall interactions. It excludes
deadline admission, real-time execution, external schedulers and
multi-task enforcement. The default image and full Linux acceptance
remain unchanged. References include the Linux
[attribute ABI](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/sched/types.h),
[scheduler syscalls](https://github.com/torvalds/linux/blob/v6.18/kernel/sched/syscalls.c)
and [fair scheduler](https://github.com/torvalds/linux/blob/v6.18/kernel/sched/fair.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_scheduler_attr.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/scheduler-attr
~~~

The [campaign](../tests/test_disk_init_scheduler_attr.py) runs guarded
frame checks, exercises every supported partial layout and compares a
private Linux child with explicit scheduling slices and utilization
clamping enabled. The comparison starts with the host's current slice.
PC and Q35 check 27 returns, six output records, size writebacks and
the remainder of the user page, then replay both observations.
