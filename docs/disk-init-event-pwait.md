# Immediate epoll waits with a temporary signal mask

The [epoll wait extension](../src/disk_init_event_pwait.inc.hepta)
accepts x86-64 epoll_pwait (281) and epoll_pwait2 (441).
The original [epoll](disk-init-event-poll.md) registration
supplies readiness and the packed event. An already ready
counter can satisfy a finite or indefinite wait immediately.
If no event is ready, zero timeout returns zero and a request
to block returns EOPNOTSUPP.

The legacy timeout consumes a signed 32-bit millisecond argument.
The second form validates a 16-byte timespec before reading a
signal mask. A supplied mask needs the full eight-byte size.
With no mask, the size argument is ignored. The single task
computes which pending signals would become deliverable after
excluding SIGKILL and SIGSTOP from the temporary mask. This
profile returns EOPNOTSUPP for a transition requiring delivery.
The original mask and both pending sets remain unchanged.
Scheduling, interruption and asynchronous delivery remain open.

See [Linux fs/eventpoll.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventpoll.c)
and [set_user_sigmask](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/signal.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_event_pwait.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/event_pwait
~~~

The [campaign](../tests/test_disk_init_event_pwait.py) checks
9,153 frames, including every byte offset for timespec and mask
inputs, size and pointer error order, pending signal combinations
and overlapping buffers. The Linux child compares 159 calls and
checks the kernel restores its signal mask. PC and Q35 each
check 25 calls, all 4,096 user bytes and saved-image replay.
