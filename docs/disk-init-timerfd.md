# Disarmed timer descriptors

The [timerfd profile](../src/disk_init_timerfd.inc.hepta)
adds x86-64 timerfd_create (283), timerfd_settime (286) and
timerfd_gettime (287). It creates anonymous files for realtime,
monotonic and boottime clocks. The single task has no alarm
wake capability. It can request nonblocking and close-on-exec
flags and duplicate an existing descriptor.

A zero expiration disarms the timer. The inode keeps its
clock, interval and flags. A subsequent query reports that
interval with zero time remaining. The setter reads both
timespecs before updating state and returns the old interval
through an optional pointer. If that output faults, the new
interval remains installed. Nonblocking reads return EAGAIN.
A disarmed timer stays silent in poll and on an epoll watch.

Timed expiration, cancellation, wakeups, blocking reads and
intervals above 9,223,372,035 seconds remain unsupported.
A nonzero expiration returns EOPNOTSUPP without replacing the
current interval. This is a bounded descriptor implementation.
See [Linux fs/timerfd.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/timerfd.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_timerfd.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/timerfd
~~~

The [campaign](../tests/test_disk_init_timerfd.py) checks
8,931 frames, both anonymous inode slots, overlapping interval
buffers, invalid flags, post-update faults and 340 calls on
Linux. PC and Q35 each verify 29 calls, the full output page
and saved-image replay, including a surviving alias and
replacement after the last close.
