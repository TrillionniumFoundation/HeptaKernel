# Level-triggered event counter polling

The [epoll provider](../src/disk_init_event_poll.inc.hepta)
adds x86-64 epoll_create (213), epoll_create1 (291), epoll_ctl
(233) and epoll_wait (232). The existing descriptor allocator
gives the epoll instance its own anonymous inode. One interest
record watches an [eventfd](disk-init-event-counter.md).
ADD, MOD and DEL retain the descriptor key, generation,
interest mask and 64-bit user data.

Readiness is level-triggered. A nonzero count is readable.
A count below UINT64_MAX minus one is writable. A ready wait
copies a packed 12-byte x86-64 event. With no ready event, zero
timeout returns zero. Waiting for a future change returns
EOPNOTSUPP here. A duplicated descriptor keeps the registered
object live. The last close retires it and inode generation
checks prevent a replacement from inheriting the watch.

One counter and one epoll instance occupy both anonymous slots.
The guest unlinks both initial files to make room. The provider
accepts the low five interest bits. Nested epoll, multiple
interests, edge-triggered delivery, timed blocking and process
wakeups remain outside this profile. Full Linux acceptance
remains unchanged.

See [Linux fs/eventpoll.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventpoll.c)
and [eventfd_poll](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventfd.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_event_poll.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/event_poll
~~~

The [campaign](../tests/test_disk_init_event_poll.py) checks
10,001 frames and 186 Linux comparisons, including empty,
readable and saturated counters. PC and Q35 each check 33
calls, the full output page and replay of the saved image.
