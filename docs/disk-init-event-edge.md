# Edge-triggered eventfd watches

The [edge extension](../src/disk_init_event_edge.inc.hepta)
adds EPOLLET to the [one-counter epoll profile](disk-init-event-poll.md).
A successful wait marks the delivered edge consumed in the
internal registration word. A second wait sees no event until
another relevant notification or a MOD. A copy fault leaves the
edge pending. Combined [EPOLLONESHOT](disk-init-event-oneshot.md)
and EPOLLET require MOD after a successful delivery.

Successful eventfd writes signal input, including a write of
zero. Reads that consume the count signal output even if the
subsequent user copy fails. Scalar and vectored I/O reach the
same notification procedure. It checks the registration and
target generation, matches the interest mask and rechecks the
actual readiness at delivery. No extra user-visible storage is
needed. The provider still has a single interest, immediate
waits and no concurrent scheduler.

See [Linux eventfd.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventfd.c)
and [eventpoll.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventpoll.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_event_edge.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/event_edge
~~~

The [campaign](../tests/test_disk_init_event_edge.py) compares
810 direct Linux calls and checks 11,664 frames across scalar and
vector wakeups, write saturation, failed copies and all three
wait forms. PC and Q35 execute 25 calls apiece, including wakeup
through a duplicated descriptor after closing the original, and
verify the complete output page again during replay.
