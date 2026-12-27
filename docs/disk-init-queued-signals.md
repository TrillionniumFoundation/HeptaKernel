# Queued self signals

The [queued signal provider](../src/disk_init_queued_signals.inc.hepta)
adds x86-64 rt_sigqueueinfo (129) and rt_tgsigqueueinfo
(297). The process variant accepts SI_USER records and the
thread variant accepts SI_TKILL records. Both use the
[blocked standard-signal queues](disk-init-pidfd-signal.md)
of task 1. They use the syscall's signal argument even if
si_signo in the supplied record differs.

This scope requires a mapped 128-byte siginfo record with
zero si_errno, the task's own identity (PID 1 and UID 0)
and no additional payload. This ensures a synchronous
wait can reconstruct the complete record from the pending
bit and scope. General SI_QUEUE payloads, external targets,
real-time event lists and unblocked delivery remain outside
this profile. Full Linux acceptance remains unchanged.

See [Linux kernel/signal.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/signal.c)
and [the siginfo layout](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/siginfo.h).

## Verification

~~~sh
export HEPTA_QMP_STARTUP_SECONDS=45
python3 -I -S -B tests/test_disk_init_queued_signals.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/queued_signals
python3 -I -S -B tests/test_disk_init_blocked_self_signals.py \
  --profile queued_signals --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/queued_signals_blocked
~~~

The [campaign](../tests/test_disk_init_queued_signals.py)
checks 12,470 frames and 54 Linux comparisons. Its Linux
child blocks SIGUSR1 and SIGUSR2, normalizes its own PID and
UID and checks synchronous consumption. Both PC and Q35 run
12 standalone and 12 signal-wait calls plus replay. The latter
includes coalescing, local priority and both siginfo outputs.
