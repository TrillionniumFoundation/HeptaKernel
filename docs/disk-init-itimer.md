# Disarmed interval timers

The [itimer provider](../src/disk_init_itimer.inc.hepta)
extends [membarrier](disk-init-membarrier.md) with getitimer (36),
alarm (37) and setitimer (38) on x86-64. All three interval timers
start disarmed. A zero expiration leaves the CPU timers' interval
available for readback and clears the real timer interval.
alarm(0) cancels the inactive real timer. Arming any timer returns
EOPNOTSUPP. Countdown, expiration, signal delivery and new active
timers remain outside this profile.

Each of ITIMER_VIRTUAL and ITIMER_PROF uses one packed word in task
bytes [122800,122816). The low 20 bits hold the microseconds and
the rest hold seconds. Intervals saturate at Linux's signed
nanosecond ceiling. Input is copied before mutation. A failed
copy of the previous value leaves an accepted update in place,
including when part of the destination extends beyond the user
page. A null new value disarms the timer. The default profile and
full Linux acceptance are unchanged.

See Linux [kernel/time/itimer.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/itimer.c)
and [include/linux/time64.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/time64.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_itimer.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/itimer
~~~

The [campaign](../tests/test_disk_init_itimer.py) tests canonical
timevals, saturation, input and output faults, overlapping buffers
and independent timer state. The Linux child runs 527 comparisons
without arming timers. PC and Q35 check 21 results each, the full
page, and saved replay.
