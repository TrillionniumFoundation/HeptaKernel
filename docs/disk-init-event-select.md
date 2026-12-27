# Selecting event descriptors

The [fd set extension](../src/disk_init_event_select.inc.hepta)
routes x86-64 select (23) and pselect6 (270) through the same
[readiness rules](disk-init-event-pollfd.md) as poll when the
task holds an eventfd, epoll, timerfd or signalfd descriptor.
It reads all three input sets before writing any result. Bits
at or above nfds are ignored. An invalid selected descriptor
returns EBADF. A descriptor ready for both input and output
contributes two to the return value.

The profile supports a single 64-bit word per set and the
eight existing descriptor slots. The packed mask argument of
pselect6 is read before timeout validation. A supplied mask
uses the same bounded check as [epoll_pwait](disk-init-event-pwait.md).
Zero timeout polls immediately. With no timeout, an immediately
ready result can return. A request to sleep, a nonzero timeout
or a transition requiring signal delivery returns EOPNOTSUPP.

See [Linux fs/select.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/select.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_event_select.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/event_select
~~~

The [campaign](../tests/test_disk_init_event_select.py) checks
6,788 frames and 409 direct Linux calls. The Linux child maps
the two descriptor numbers into its own sets and compares the
count and every output byte. PC and Q35 each verify 19 calls
and saved-image replay across all four descriptor kinds.
