# Scheduler policy and parameters for the single task

The [policy provider](../src/disk_init_scheduler_policy.inc.hepta)
extends [CPU and I/O priorities](disk-init-priorities.md). The word at
task offset 122336 holds the scheduling policy and SCHED_RESET_ON_FORK.
It starts at SCHED_NORMAL. PIDs 0 and 1 address the live task.

| Number | Call | Scope |
| --- | --- | --- |
| 142 | sched_setparam | Check a four-byte priority and retain policy and reset state |
| 143 | sched_getparam | Return a zero priority for a non-real-time policy |
| 144 | sched_setscheduler | Set NORMAL, BATCH or IDLE and the reset flag |
| 145 | sched_getscheduler | Return the policy including the reset flag |

The unprivileged task cannot select a real-time policy, clear a
previously set reset flag or leave IDLE. IDLE changes the inherited
I/O class for group and user queries. Explicit I/O priorities retain
their raw value. The selector shares the existing metadata provider
and its checked object boundary.

This profile has a single runnable task. It does not implement
multi-task scheduling, fork inheritance, deadline parameters,
real-time execution or external schedulers. SCHED_EXT requests with
zero priority return EOPNOTSUPP. Parameter buffers must fit the single
user page. The default image and full Linux acceptance remain
unchanged. Reference behavior comes from
[Linux scheduler syscalls](https://github.com/torvalds/linux/blob/v6.18/kernel/sched/syscalls.c)
and the [I/O priority helpers](https://github.com/torvalds/linux/blob/v6.18/include/linux/ioprio.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_scheduler_policy.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/scheduler-policy
~~~

The [campaign](../tests/test_disk_init_scheduler_policy.py) checks
the selector, guarded state, invalid PIDs, error ordering, unaligned
user pointers and the last four bytes of the page. Linux comparisons
change the policy only inside a dedicated child process. PC and Q35
compare all 34 returns, both parameter outputs and the full page
before replaying the saved run.
