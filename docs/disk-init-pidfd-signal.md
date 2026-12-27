# Self-directed pidfd signals

The [pidfd_send_signal provider](../src/disk_init_pidfd_signal.inc.hepta)
adds x86-64 syscall 424 for the [self pidfds](disk-init-process-advice.md).
Signal zero checks for a target. The PIDFD_SIGNAL_THREAD and
PIDFD_SIGNAL_THREAD_GROUP flags override the default scope.

For a blocked standard signal in the existing synchronous set
(1, 2, 10, 12, 13, 14 and 15), the provider sets a pending bit
for the thread or process. Repeated sends coalesce by scope.
The [mask](../src/disk_init_sigmask.inc.hepta) and
[synchronous wait](../src/disk_init_signal_wait.inc.hepta) providers
read the same bytes at [119568,119592). Unblocked delivery,
real-time queues, explicit siginfo payloads, process-group
broadcasts and external pidfds remain outside this profile.
Full Linux acceptance remains unchanged.

See [Linux kernel/signal.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/signal.c)
and [the pidfd flags](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/pidfd.h).

## Verification

~~~sh
export HEPTA_QMP_STARTUP_SECONDS=45
python3 -I -S -B tests/test_disk_init_pidfd_signal.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/pidfd_signal
python3 -I -S -B tests/test_disk_init_blocked_self_signals.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/pidfd_signal_blocked
~~~

The [campaign](../tests/test_disk_init_pidfd_signal.py)
checks 18,956 frames and 64 Linux comparisons. The Linux
child blocks SIGUSR1 and SIGUSR2, sends only to itself and
checks the origin, scope and order of synchronous consumption.
A [second guest](../tests/test_disk_init_blocked_self_signals.py)
links the pinned signal-wait inputs and checks real mask, pending
and wait operations. PC and Q35 each verify 12 returns in each
guest, the full data page and replay.
