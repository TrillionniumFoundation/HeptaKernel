# Single-CPU affinity and fair scheduling interval

The [CPU scheduling profile](../src/disk_init_scheduler_cpu.inc.hepta)
extends [scheduler attributes](disk-init-scheduler-attr.md) with
x86-64 sched_rr_get_interval (148) and sched_setaffinity (203).
The existing [CPU query provider](disk-init-cpu-queries.md) still
answers sched_getaffinity (204).

The only available CPU is CPU 0. The setter copies the mask logically
up to the eight-byte cpumask width and accepts precisely those
requests whose intersection with the active CPU set is nonempty.
Every accepted request therefore retains the same effective mask.
There is no CPU migration or hotplug state. Invalid input ranges fail
before PID lookup. A zero-length mask needs no user memory.

The interval query uses the task's fair slice and a 1000 Hz tick for
this profile. It reports whole ticks as a 16-byte timespec. Sub-tick
slices produce a zero interval. The calculation follows the
[Linux scheduling calls](https://github.com/torvalds/linux/blob/v6.18/kernel/sched/syscalls.c),
[fair scheduler](https://github.com/torvalds/linux/blob/v6.18/kernel/sched/fair.c)
and [NS_TO_JIFFIES](https://github.com/torvalds/linux/blob/v6.18/kernel/sched/sched.h).
The profile does not implement real-time scheduling or multiprocessor
load balancing. The default image and full Linux acceptance remain
unchanged.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_scheduler_cpu.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/scheduler-cpu
~~~

The [campaign](../tests/test_disk_init_scheduler_cpu.py) checks all
one-byte masks and slice boundaries up to 100 ms. A private Linux
child maps one available host CPU to guest CPU 0. It checks the
effective mask after successful calls and compares intervals using
explicit fair slices. PC and Q35 check the 24 returns, affinity masks,
timespecs and complete user page before replay.
