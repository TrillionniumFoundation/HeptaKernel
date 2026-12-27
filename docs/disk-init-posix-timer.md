# Disarmed POSIX timers

The [timer provider](../src/disk_init_posix_timer.inc.hepta)
extends [the IPC and memory profiles](disk-init-shm-lock.md)
with x86-64 timer_create (222), timer_gettime (224),
timer_getoverrun (225) and timer_delete (226). It supports
one timer on CLOCK_REALTIME or CLOCK_MONOTONIC with explicit
SIGEV_NONE notification. A newly created timer is disarmed
and has zero overruns. The signed 32-bit ID is copied to user
memory. Deleting it invalidates the ID and releases the slot.

The ID and clock marker occupy [122224,122232) between the
nonblocking flags and the named-creation records. Invalid
event or result spans cannot occupy a free slot. This profile
has no active expiration, signal notification or timer_settime.
Full Linux acceptance remains unchanged.

See Linux [kernel/time/posix-timers.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/posix-timers.c)
and [the signal event layout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/siginfo.h).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_posix_timer.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/posix_timer
~~~

The [campaign](../tests/test_disk_init_posix_timer.py) checks
13,151 frames and 83 Linux comparisons, including aliasing
of event and ID spans. The Linux child normalizes its own
timer IDs and verifies that deletion makes them unusable.
PC and Q35 each check 17 calls, full-page output and replay.
