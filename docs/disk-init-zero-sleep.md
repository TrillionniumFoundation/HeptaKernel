# Zero-duration sleep requests

The [sleep provider](../src/disk_init_zero_sleep.inc.hepta)
implements immediate x86-64 nanosleep (35) and
clock_nanosleep (230) completion. CLOCK_REALTIME,
CLOCK_MONOTONIC, CLOCK_BOOTTIME and CLOCK_TAI accept
a zero request in relative or absolute mode. The request
is read as two signed 64-bit fields. Success leaves the
remaining-time pointer untouched, including when it aliases
the request.

An invalid duration returns EINVAL, an unreadable timespec
returns EFAULT and an unsupported clock returns EOPNOTSUPP
or EINVAL according to the bounded clock table. This profile
uses the [timer timespec checks](disk-init-timer-disarm.md).
All positive durations return EOPNOTSUPP. There is no
clock progression, timed blocking, signal interruption or
CPU clock sleep here. Full Linux acceptance remains unchanged.

See [Linux hrtimer.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/hrtimer.c)
and [posix-timers.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/posix-timers.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_zero_sleep.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/zero_sleep
~~~

The [campaign](../tests/test_disk_init_zero_sleep.py) checks
11,799 frames and 530 Linux comparisons, including unaligned
requests and overlapping buffers. PC and Q35 each check 17
returns, the entire page and replay of the saved guest image.
