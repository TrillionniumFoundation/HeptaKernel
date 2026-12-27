# Polling eventfd and epoll descriptors

The [pollfd extension](../src/disk_init_event_pollfd.inc.hepta)
handles x86-64 poll (7) and ppoll (271) when the descriptor
graph contains a live eventfd or epoll descriptor. Other
calls continue down the existing routing path. Each array
entry produces a 16-bit revents result. Negative descriptors
are ignored, missing descriptors report POLLNVAL and repeated
entries contribute independently to the return count.

An eventfd reports input or output according to its current
counter. An epoll instance reports input and normal read
readiness for a deliverable event. Inspecting that readiness
preserves the watch, including when [edge-triggered](disk-init-event-edge.md)
or [single-delivery](disk-init-event-oneshot.md). Polling
checks the target generation and any previously consumed edge.
Regular descriptors retain the existing file readiness mask.

This profile limits an array to eight entries and requires
zero timeout. Immediate ppoll validates a supplied temporary
mask as in [epoll_pwait](disk-init-event-pwait.md). Waiting,
asynchronous delivery and large arrays remain out of scope.
See [Linux fs/select.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/select.c)
and [fs/eventpoll.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/eventpoll.c).

## Verification

~~~sh
HEPTA_QMP_STARTUP_SECONDS=45 python3 -I -S -B tests/test_disk_init_event_pollfd.py \
  --compiler /absolute/path/to/user-views \
  --disjoint /absolute/path/to/disjoint/compiler \
  --qemu /absolute/path/to/run-qemu --output build/event_pollfd
~~~

The [campaign](../tests/test_disk_init_event_pollfd.py) checks
5,834 frames, 160 Linux calls, all array offsets, count and
mask errors, repeated entries and readback of the full page.
PC and Q35 each execute 19 calls plus saved-image replay.
