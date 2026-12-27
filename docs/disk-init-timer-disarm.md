# Disarming a POSIX timer

The [timer_settime provider](../src/disk_init_timer_disarm.inc.hepta)
implements x86-64 syscall 223 on a live
[SIGEV_NONE timer](disk-init-posix-timer.md). A zero it_value
disarms the timer even when it_interval is nonzero. Relative
and absolute requests have identical effects for zero expiry.
The optional old-setting result is a zeroed 32-byte itimerspec
because this profile only admits disarmed timers.

The implementation reads both timespecs before touching the
result, so overlapping input and output are supported. Linux
rejects an absent input with EINVAL, an unreadable input with
EFAULT, and negative or unnormalized fields with EINVAL.
A representable nonzero expiry returns EOPNOTSUPP here.
This profile has no active timer or signal delivery. Full Linux
acceptance remains unchanged.

See [Linux posix-timers.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/posix-timers.c)
for the syscall, common_timer_set and posix_timer_set_common.

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_timer_disarm.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/timer_disarm
~~~

The [campaign](../tests/test_disk_init_timer_disarm.py)
covers 10,646 native frames and 172 Linux comparisons,
including invalidation after deletion and reads after a
disarm. Both PC and Q35 check 16 returns, the entire page
and replay of the saved guest image.
