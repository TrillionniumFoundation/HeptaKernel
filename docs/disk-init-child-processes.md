# Session checks and waitid on the childless task

The [child process provider](../src/disk_init_child_processes.inc.hepta)
extends the [ownership profile](disk-init-chown.md). The running task
has PID, process group and session ID 1. It is the session leader and
has no children. No new sessions or process groups can be created in
this state.

* setpgid (109) checks the effective group argument before the task
  lookup, including the rule that a zero group selects the target PID.
  Invalid groups yield EINVAL, missing targets ESRCH and attempts to
  move the session leader EPERM.
* setsid (112) returns EPERM for the session leader.
* waitid (247) validates the selector, signed ID, allowed option bits
  and requested events. Valid P_ALL, P_PID and P_PGID requests find no
  child and return ECHILD. No descriptor in this profile is a pidfd.
  P_PIDFD with a nonnegative descriptor returns EBADF.

The x86-64 waitid error path still writes six 32-bit fields if the
siginfo pointer is non-null. The provider preserves the four bytes
of alignment padding after si_code and the remaining union bytes.
It checks each store separately. A fault returns EFAULT after any
completed stores. The rusage pointer stays untouched. No child
creation, event delivery or reaping is implemented. The default
images and full Linux acceptance remain unchanged.

The reference paths are the pinned Linux
[session operations](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c),
[wait implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c)
and [wait options](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/wait.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_child_processes.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/child_processes
~~~

The [campaign](../tests/test_disk_init_child_processes.py) checks the
registers, protected memory, option precedence and boundary faults.
An isolated Linux child becomes a session leader and compares all
three syscalls including waitid output bytes. PC and Q35 compare
23 returns and the entire page, then replay both observations.
