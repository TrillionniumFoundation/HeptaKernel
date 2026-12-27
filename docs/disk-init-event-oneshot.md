# Single-delivery epoll watches

The [EPOLLONESHOT extension](../src/disk_init_event_oneshot.inc.hepta)
accepts bit 30 at registration and on EPOLL_CTL_MOD. Copying a
ready event to the user page clears the active interest bits.
A failed copy leaves the registration armed. A disabled watch
still exists, so adding the same target returns EEXIST. MOD
supplies the new interest and 64-bit data and rearms the watch.

The same interest state backs epoll_wait, epoll_pwait and
epoll_pwait2. Plain watches keep their level-triggered behavior.
This profile inherits the [one-counter](disk-init-event-poll.md)
and [immediate wait](disk-init-event-pwait.md) limits.
See [Linux epoll_sendevents](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventpoll.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_event_oneshot.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/event_oneshot
~~~

The [campaign](../tests/test_disk_init_event_oneshot.py) checks
13,266 frames, including all user-page offsets, 166 Linux
comparisons and 22 guest returns on each of PC and Q35. Both
guest runs check the entire output page and saved-image replay.
