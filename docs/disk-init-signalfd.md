# Signal descriptors and blocked self notifications

The [signal descriptor extension](../src/disk_init_signalfd.inc.hepta)
handles x86-64 signalfd (282) and signalfd4 (289), including
mask replacement on a live descriptor. The shared anonymous
inode holds the effective mask. SIGKILL and SIGSTOP are always
excluded. Changing the mask through a duplicate leaves file
status and close-on-exec flags alone.

A scalar read consumes matching thread-directed notifications
before process-directed ones, in ascending signal order within
each pending set. It emits complete 128-byte signalfd_siginfo
records using the single task's sender identity and SI_TKILL or
SI_USER. The supported standard signals share the existing
[queued notification](disk-init-queued-signals.md) bitmaps.
Poll reports input readiness without dequeuing. A copy fault
after dequeue consumes that signal. If previous records were
copied, the caller receives their byte count.

This profile excludes blocking, vector reads, real-time queues,
unblocked delivery and unrelated senders. The complete record
must fit the single user page. Linux reference tests restrict
signal generation to blocked SIGUSR1 and SIGUSR2 in an isolated
child and compare its actual sender IDs.

See [Linux fs/signalfd.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/signalfd.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_signalfd.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/signalfd
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_blocked_signalfd.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/blocked-signalfd
~~~

The [standalone campaign](../tests/test_disk_init_signalfd.py)
checks 10,358 frames and 93 Linux calls. PC and Q35 each
verify 24 returns, the entire page and saved-image replay.
The [blocked campaign](../tests/test_disk_init_blocked_signalfd.py)
uses the pinned signal-mask front end and the same four
ordinary objects. Both boards verify 31 returns, including
mask installation, queueing, readiness and a two-record read.
